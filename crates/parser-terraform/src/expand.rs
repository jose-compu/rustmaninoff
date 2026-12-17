//! Local module expansion, `count` / `for_each` expansion and edges through `var` / `local`
//! references (#17, #19). Runs once per scan over the Terraform files the scan discovered.
//! Only local module sources (`./`, `../`) are read, from disk. Registry and git sources are
//! never fetched.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use hcl::expr::{Expression, TraversalOperator};
use hcl::structure::Body;
use rustmaninoff_ir::{Diagnostic, Edge, EdgeKind, ParseOutput, Resource, ResourceRef, Value};

use crate::EvalContext;

const MAX_DEPTH: usize = 16;
const MAX_INSTANCES: u64 = 1_000;
const MODULE_TYPE: &str = "_module";

#[derive(Clone, Debug)]
pub(crate) struct ModuleCall {
    name: String,
    source: Option<String>,
    inputs: Vec<(String, Expression)>,
    count: Option<Expression>,
    for_each: Option<Expression>,
    line: usize,
}

#[derive(Clone, Debug)]
pub(crate) enum Expansion {
    Count(Expression),
    ForEach(Expression),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FileInfo {
    modules: Vec<ModuleCall>,
    expansions: HashMap<(String, String), Expansion>,
    var_defaults: HashMap<String, Expression>,
    /// `var.x` / `local.x` / `module.m` references per resource: (type, name) -> refs.
    refs: HashMap<(String, String), Vec<SymRef>>,
    locals: HashMap<String, Expression>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum SymRef {
    Var(String),
    Local(String),
    Module(String),
}

#[derive(Clone, Debug, Default)]
struct Scope {
    vars: BTreeMap<String, Value>,
    specials: Vec<(&'static str, &'static str, Value)>,
    locals: BTreeMap<String, Value>,
    /// Dynamic block iterators, innermost last: (name, {key, value}).
    iterators: Vec<(String, Value)>,
}

fn is_tf(path: &Path) -> bool {
    let name = path.to_string_lossy();
    name.ends_with(".tf")
        || name.ends_with(".tf.json")
        || name.ends_with(".tofu")
        || name.ends_with(".tofu.json")
}

pub(crate) fn collect(path: &Path, source: &str) -> Option<FileInfo> {
    if !needs_collect(path, source) {
        return None;
    }
    let body = parse_body_any(path, source)?;
    collect_body(path, source, &body)
}

fn needs_collect(path: &Path, source: &str) -> bool {
    is_tf(path)
        && (source.contains("module")
            || source.contains("count")
            || source.contains("for_each")
            || source.contains("var.")
            || source.contains("local."))
}

/// Whether a file can mention the instance scope at all.
fn may_be_scoped(source: &str) -> bool {
    ["var.", "local.", "count.", "each.", "module."]
        .iter()
        .any(|k| source.contains(k))
}

fn is_json(path: &Path) -> bool {
    path.extension().and_then(|ext| ext.to_str()) == Some("json")
        || path.to_string_lossy().ends_with(".tf.json")
        || path.to_string_lossy().ends_with(".tofu.json")
}

fn collect_body(_path: &Path, source: &str, body: &Body) -> Option<FileInfo> {
    let mut info = FileInfo::default();
    let mut module_lines: Vec<usize> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            l.trim_start().starts_with("module ") || l.trim_start().starts_with("module\"")
        })
        .map(|(i, _)| i + 1)
        .collect();
    module_lines.reverse();
    for block in body.blocks() {
        match block.identifier() {
            "module" => {
                let Some(name) = block.labels().first() else {
                    continue;
                };
                let mut call = ModuleCall {
                    name: name.as_str().to_string(),
                    source: None,
                    inputs: Vec::new(),
                    count: None,
                    for_each: None,
                    line: module_lines.pop().unwrap_or(1),
                };
                for attribute in block.body().attributes() {
                    match attribute.key() {
                        "source" => {
                            call.source = match attribute.expr() {
                                Expression::String(s) => Some(s.clone()),
                                _ => None,
                            };
                        }
                        "count" => call.count = Some(attribute.expr().clone()),
                        "for_each" => call.for_each = Some(attribute.expr().clone()),
                        "providers" | "depends_on" | "version" => {}
                        key => call
                            .inputs
                            .push((key.to_string(), attribute.expr().clone())),
                    }
                }
                info.modules.push(call);
            }
            "resource" | "data" => {
                let labels: Vec<String> = block
                    .labels()
                    .iter()
                    .map(|l| l.as_str().to_string())
                    .collect();
                if labels.len() < 2 {
                    continue;
                }
                let kind = if block.identifier() == "data" {
                    rustmaninoff_ir::ResourceKind::Data
                } else {
                    rustmaninoff_ir::ResourceKind::Managed
                };
                let rtype = crate::resource_type_name(kind, &labels[0]);
                let key = (rtype, labels[1].clone());
                for attribute in block.body().attributes() {
                    match attribute.key() {
                        "count" => {
                            info.expansions
                                .insert(key.clone(), Expansion::Count(attribute.expr().clone()));
                        }
                        "for_each" => {
                            info.expansions
                                .insert(key.clone(), Expansion::ForEach(attribute.expr().clone()));
                        }
                        _ => {}
                    }
                }
                let mut refs = Vec::new();
                collect_sym_refs_body(block.body(), &mut refs);
                if !refs.is_empty() {
                    info.refs.insert(key, refs);
                }
            }
            "variable" => {
                let Some(name) = block.labels().first() else {
                    continue;
                };
                for attribute in block.body().attributes() {
                    if attribute.key() == "default" {
                        info.var_defaults
                            .insert(name.as_str().to_string(), attribute.expr().clone());
                    }
                }
            }
            "locals" => {
                for attribute in block.body().attributes() {
                    info.locals
                        .insert(attribute.key().to_string(), attribute.expr().clone());
                }
            }
            _ => {}
        }
    }
    Some(info)
}

fn collect_sym_refs_body(body: &Body, out: &mut Vec<SymRef>) {
    for attribute in body.attributes() {
        if attribute.key() == "depends_on" {
            continue;
        }
        collect_sym_refs(attribute.expr(), out);
    }
    for block in body.blocks() {
        collect_sym_refs_body(block.body(), out);
    }
}

fn collect_sym_refs(expr: &Expression, out: &mut Vec<SymRef>) {
    match expr {
        Expression::Traversal(t) => {
            if let Expression::Variable(v) = &t.expr {
                let first = t.operators.iter().find_map(|op| match op {
                    TraversalOperator::GetAttr(id) => Some(id.as_str().to_string()),
                    _ => None,
                });
                if let Some(first) = first {
                    let sym = match v.as_str() {
                        "var" => Some(SymRef::Var(first)),
                        "local" => Some(SymRef::Local(first)),
                        "module" => Some(SymRef::Module(first)),
                        _ => None,
                    };
                    if let Some(sym) = sym {
                        if !out.contains(&sym) {
                            out.push(sym);
                        }
                    }
                }
            }
            collect_sym_refs(&t.expr, out);
        }
        Expression::TemplateExpr(t) => {
            let raw = match t.as_ref() {
                hcl::expr::TemplateExpr::QuotedString(s) => s.clone(),
                hcl::expr::TemplateExpr::Heredoc(h) => h.template.clone(),
            };
            let mut rest = raw.as_str();
            while let Some(start) = rest.find("${") {
                let after = &rest[start + 2..];
                let Some(end) = after.find('}') else { break };
                if let Ok(inner) = hcl::from_str::<Expression>(after[..end].trim()) {
                    collect_sym_refs(&inner, out);
                }
                rest = &after[end + 1..];
            }
        }
        Expression::String(s) => {
            if let Some(inner) = whole_interpolation(s) {
                if let Ok(inner) = hcl::from_str::<Expression>(inner) {
                    collect_sym_refs(&inner, out);
                }
            }
        }
        Expression::Array(items) => items.iter().for_each(|i| collect_sym_refs(i, out)),
        Expression::Object(obj) => obj.iter().for_each(|(_, v)| collect_sym_refs(v, out)),
        Expression::Parenthesis(inner) => collect_sym_refs(inner, out),
        Expression::Conditional(c) => {
            collect_sym_refs(&c.cond_expr, out);
            collect_sym_refs(&c.true_expr, out);
            collect_sym_refs(&c.false_expr, out);
        }
        Expression::FuncCall(call) => call.args.iter().for_each(|a| collect_sym_refs(a, out)),
        _ => {}
    }
}

// ---------------------------------------------------------------- expression evaluation

fn whole_interpolation(s: &str) -> Option<&str> {
    let inner = s.trim().strip_prefix("${")?.strip_suffix('}')?.trim();
    if inner.contains("${") || inner.contains("%{") {
        return None;
    }
    Some(inner)
}

fn eval(expr: &Expression, scope: &Scope) -> Option<Value> {
    match expr {
        Expression::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(Value::Number(i.into()))
            } else {
                serde_json::Number::from_f64(n.as_f64()?).map(Value::Number)
            }
        }
        Expression::Bool(b) => Some(Value::Bool(*b)),
        Expression::Null => Some(Value::Null),
        Expression::String(s) => {
            if let Some(inner) = whole_interpolation(s) {
                return eval(&parse_expr(inner)?, scope);
            }
            if s.contains("${") {
                return None;
            }
            Some(Value::string(s.clone()))
        }
        Expression::TemplateExpr(t) => {
            let raw = match t.as_ref() {
                hcl::expr::TemplateExpr::QuotedString(s) => s.clone(),
                hcl::expr::TemplateExpr::Heredoc(h) => h.template.clone(),
            };
            eval(&Expression::String(raw), scope)
        }
        Expression::Parenthesis(inner) => eval(inner, scope),
        Expression::Traversal(t) => {
            let Expression::Variable(v) = &t.expr else {
                return None;
            };
            let root = v.as_str();
            let mut steps: Vec<Step> = Vec::new();
            for op in &t.operators {
                match op {
                    TraversalOperator::GetAttr(id) => {
                        steps.push(Step::Key(id.as_str().to_string()))
                    }
                    TraversalOperator::Index(i) => steps.push(Step::Index(eval(i, scope)?)),
                    _ => return None,
                }
            }
            let mut base = match root {
                "var" => {
                    let Some(Step::Key(name)) = steps.first() else {
                        return None;
                    };
                    let v = scope.vars.get(name)?.clone();
                    steps.remove(0);
                    v
                }
                "count" | "each" => {
                    let Some(Step::Key(name)) = steps.first() else {
                        return None;
                    };
                    let v = scope
                        .specials
                        .iter()
                        .find(|(r, a, _)| *r == root && *a == name)?
                        .2
                        .clone();
                    steps.remove(0);
                    v
                }
                "local" => {
                    let Some(Step::Key(name)) = steps.first() else {
                        return None;
                    };
                    let v = scope.locals.get(name)?.clone();
                    steps.remove(0);
                    v
                }
                other => scope
                    .iterators
                    .iter()
                    .rev()
                    .find(|(name, _)| name == other)?
                    .1
                    .clone(),
            };
            for step in steps {
                base = match (step, base) {
                    (Step::Key(k), Value::Object(map)) => map.get(&k)?.clone(),
                    (Step::Key(k), Value::Array(items)) => {
                        let found: Vec<Value> =
                            items.iter().filter_map(|i| i.get(&k).cloned()).collect();
                        if found.is_empty() {
                            return None;
                        } else {
                            Value::Array(found)
                        }
                    }
                    (Step::Index(Value::Number(n)), Value::Array(items)) => {
                        items.get(n.as_u64()? as usize)?.clone()
                    }
                    (Step::Index(Value::String(k)), Value::Object(map)) => map.get(&k)?.clone(),
                    _ => return None,
                };
            }
            Some(base)
        }
        Expression::Array(items) => items
            .iter()
            .map(|i| eval(i, scope))
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Expression::Object(obj) => {
            let mut map = BTreeMap::new();
            for (k, v) in obj.iter() {
                let key = match k {
                    hcl::expr::ObjectKey::Identifier(id) => id.as_str().to_string(),
                    hcl::expr::ObjectKey::Expression(e) => match eval(e, scope)? {
                        Value::String(s) => s,
                        _ => return None,
                    },
                    _ => return None,
                };
                map.insert(key, eval(v, scope)?);
            }
            Some(Value::Object(map))
        }
        Expression::FuncCall(call)
            if !call.expand_final && crate::funcs::supported(call.name.name.as_str()) =>
        {
            let args = call
                .args
                .iter()
                .map(|a| eval(a, scope))
                .collect::<Option<Vec<_>>>()?;
            crate::funcs::call(call.name.name.as_str(), &args)
        }
        _ => None,
    }
}

enum Step {
    Key(String),
    Index(Value),
}

// ---------------------------------------------------------------- instances

enum Instances {
    List(Vec<(String, Scope)>),
    Unknown,
    Single,
}

fn instances(
    count: Option<&Expression>,
    for_each: Option<&Expression>,
    scope: &Scope,
) -> Instances {
    if let Some(expr) = count {
        let n = match eval(expr, scope) {
            Some(Value::Number(n)) => n.as_u64().or_else(|| {
                n.as_f64()
                    .filter(|f| f.fract() == 0.0 && *f >= 0.0)
                    .map(|f| f as u64)
            }),
            Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        let Some(n) = n.filter(|n| *n <= MAX_INSTANCES) else {
            return Instances::Unknown;
        };
        return Instances::List(
            (0..n)
                .map(|i| {
                    let mut s = scope.clone();
                    s.specials.retain(|(r, _, _)| *r != "count");
                    s.specials.push(("count", "index", Value::Number(i.into())));
                    (format!("[{i}]"), s)
                })
                .collect(),
        );
    }
    if let Some(expr) = for_each {
        let entries: Vec<(String, Value)> = match eval(expr, scope) {
            Some(Value::Object(map)) => map.into_iter().collect(),
            Some(Value::Array(items)) => {
                let mut keys = Vec::new();
                for item in items {
                    match item {
                        Value::String(s) => keys.push(s),
                        Value::Number(n) => keys.push(n.to_string()),
                        _ => return Instances::Unknown,
                    }
                }
                keys.sort();
                keys.dedup();
                keys.into_iter()
                    .map(|k| (k.clone(), Value::string(k)))
                    .collect()
            }
            _ => return Instances::Unknown,
        };
        if entries.len() as u64 > MAX_INSTANCES {
            return Instances::Unknown;
        }
        return Instances::List(
            entries
                .into_iter()
                .map(|(k, v)| {
                    let mut s = scope.clone();
                    s.specials.retain(|(r, _, _)| *r != "each");
                    s.specials.push(("each", "key", Value::string(k.clone())));
                    s.specials.push(("each", "value", v));
                    (
                        format!("[{}]", serde_json::to_string(&k).unwrap_or_default()),
                        s,
                    )
                })
                .collect(),
        );
    }
    Instances::Single
}

fn substitute(value: &mut Value, scope: &Scope) {
    match value {
        Value::String(s) => {
            if let Some(inner) = whole_interpolation(s) {
                if inner.starts_with("count.")
                    || inner.starts_with("each.")
                    || inner.starts_with("var.")
                {
                    if let Ok(expr) = hcl::from_str::<Expression>(inner) {
                        if let Some(v) = eval(&expr, scope) {
                            if !matches!(v, Value::Unknown { .. }) {
                                *value = v;
                            }
                        }
                    }
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| substitute(i, scope)),
        Value::Object(map) => map.values_mut().for_each(|v| substitute(v, scope)),
        _ => {}
    }
}

// ---------------------------------------------------------------- module graph

#[derive(Clone)]
struct LoadedFile {
    path: PathBuf,
    source: String,
    /// Raw HCL body, parsed once per file and shared by collect, raw bodies and resources.
    body: std::sync::OnceLock<Option<std::sync::Arc<Body>>>,
    info: std::sync::OnceLock<Option<FileInfo>>,
    /// (resource type, name) -> raw attribute expressions, only for files with variables or expansion.
    raw: std::sync::OnceLock<HashMap<(String, String), Body>>,
    /// Parsed once per file; every module instance clones from here instead of reparsing.
    parsed: std::sync::OnceLock<ParseOutput>,
    scoped: std::sync::OnceLock<bool>,
}

impl LoadedFile {
    fn body(&self) -> Option<&Body> {
        self.body
            .get_or_init(|| parse_body_any(&self.path, &self.source))
            .as_deref()
    }

    fn info(&self) -> Option<&FileInfo> {
        self.info
            .get_or_init(|| {
                if !needs_collect(&self.path, &self.source) {
                    return None;
                }
                self.body()
                    .and_then(|b| collect_body(&self.path, &self.source, b))
            })
            .as_ref()
    }

    fn scoped(&self) -> bool {
        *self.scoped.get_or_init(|| may_be_scoped(&self.source))
    }

    fn raw(&self) -> &HashMap<(String, String), Body> {
        self.raw.get_or_init(|| match self.body() {
            Some(b) if self.scoped() => raw_bodies_from(b),
            _ => HashMap::new(),
        })
    }

    fn parsed(&self, external: &EvalContext) -> &ParseOutput {
        self.parsed.get_or_init(|| {
            if is_json(&self.path) {
                return crate::parse_json(&self.path, &self.source, external);
            }
            match self.body() {
                Some(b) => crate::parse_body(&self.path, &self.source, b, external),
                None => crate::parse_file_with_context(&self.path, &self.source, external),
            }
        })
    }
}

/// HCL bodies parsed by the scanner (on worker threads), reused by expansion.
static BODIES: std::sync::Mutex<Option<HashMap<PathBuf, std::sync::Arc<Body>>>> =
    std::sync::Mutex::new(None);

fn bodies() -> std::sync::MutexGuard<'static, Option<HashMap<PathBuf, std::sync::Arc<Body>>>> {
    BODIES.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn remember_body(path: &Path, body: &Body) {
    let mut guard = bodies();
    let map = guard.get_or_insert_with(HashMap::new);
    map.insert(path.to_path_buf(), std::sync::Arc::new(body.clone()));
}

fn parse_body_any(path: &Path, source: &str) -> Option<std::sync::Arc<Body>> {
    if let Some(body) = bodies().as_ref().and_then(|m| m.get(path)).cloned() {
        return Some(body);
    }
    let body = if path.to_string_lossy().ends_with(".json") {
        serde_json::from_str::<serde_json::Value>(source)
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
    } else {
        hcl::from_str::<Body>(source).ok()
    };
    body.map(std::sync::Arc::new)
}

fn mentions_scope(body: Option<&Body>) -> bool {
    body.map(|b| {
        let text = hcl::to_string(b).unwrap_or_default();
        text.contains("var.")
    })
    .unwrap_or(false)
}

fn raw_bodies(path: &Path, source: &str) -> HashMap<(String, String), Body> {
    if !is_tf(path) {
        return HashMap::new();
    }
    let Some(body) = parse_body_any(path, source) else {
        return HashMap::new();
    };
    raw_bodies_from(&body)
}

fn raw_bodies_from(body: &Body) -> HashMap<(String, String), Body> {
    let mut out = HashMap::new();
    for block in body.blocks() {
        if !matches!(block.identifier(), "resource" | "data") {
            continue;
        }
        let labels: Vec<String> = block
            .labels()
            .iter()
            .map(|l| l.as_str().to_string())
            .collect();
        if labels.len() < 2 {
            continue;
        }
        let kind = if block.identifier() == "data" {
            rustmaninoff_ir::ResourceKind::Data
        } else {
            rustmaninoff_ir::ResourceKind::Managed
        };
        out.insert(
            (
                crate::resource_type_name(kind, &labels[0]),
                labels[1].clone(),
            ),
            block.body().clone(),
        );
    }
    out
}

fn normalize_dir(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out.canonicalize().unwrap_or(out)
}

fn is_local_source(source: &str) -> bool {
    source.starts_with("./") || source.starts_with("../")
}

#[derive(Clone)]
struct Unit {
    resources: Vec<Resource>,
    edges: Vec<Edge>,
    diagnostics: Vec<Diagnostic>,
}

struct Scan<'a> {
    external: &'a EvalContext,
    cache: std::sync::Mutex<HashMap<PathBuf, std::sync::Arc<Vec<LoadedFile>>>>,
    /// Canonical directories, so repeated lookups do not hit the filesystem again.
    dirs: std::sync::Mutex<HashMap<PathBuf, PathBuf>>,
}

impl Scan<'_> {
    fn normalize(&self, path: &Path) -> PathBuf {
        let mut dirs = self.dirs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(d) = dirs.get(path) {
            return d.clone();
        }
        let d = normalize_dir(path);
        dirs.insert(path.to_path_buf(), d.clone());
        d
    }

    fn dir_files(&self, dir: &Path) -> std::sync::Arc<Vec<LoadedFile>> {
        if let Some(files) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(dir)
        {
            return files.clone();
        }
        let mut files = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .map(|e| e.path())
                .filter(|p| is_tf(p))
                .collect();
            paths.sort();
            for path in paths {
                if std::fs::metadata(&path)
                    .map(|m| m.len() > 10 * 1024 * 1024)
                    .unwrap_or(true)
                {
                    continue;
                }
                let Ok(source) = std::fs::read_to_string(&path) else {
                    continue;
                };
                files.push(LoadedFile {
                    path,
                    source,
                    body: std::sync::OnceLock::new(),
                    info: std::sync::OnceLock::new(),
                    raw: std::sync::OnceLock::new(),
                    parsed: std::sync::OnceLock::new(),
                    scoped: std::sync::OnceLock::new(),
                });
            }
        }
        let files = std::sync::Arc::new(files);
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(dir.to_path_buf(), files.clone());
        files
    }

    /// Parse one module directory with the given scope, expand its resources and nested modules.
    fn module_unit(&self, dir: &Path, scope: &Scope, depth: usize, chain: &[PathBuf]) -> Unit {
        let mut unit = Unit {
            resources: Vec::new(),
            edges: Vec::new(),
            diagnostics: Vec::new(),
        };
        let files = self.dir_files(dir);
        for file in files.iter() {
            let parsed = file.parsed(self.external);
            unit.diagnostics.extend(parsed.diagnostics.iter().cloned());
            for resource in &parsed.resources {
                let mut resource = resource.clone();
                let key = (resource.resource_type.clone(), resource.name.clone());
                let raw = file.raw().get(&key);
                if file.scoped() {
                    reevaluate(&mut resource, raw, scope);
                }
                let expansion = file.info().and_then(|i| i.expansions.get(&key)).cloned();
                let mut instances = expand_resource(resource, expansion.as_ref(), scope);
                if expansion.is_some() && file.scoped() {
                    // Instances carry count.index / each.*; evaluate them per instance.
                    let list = expansion
                        .as_ref()
                        .map(|e| match e {
                            Expansion::Count(c) => instances_scopes(Some(c), None, scope),
                            Expansion::ForEach(f) => instances_scopes(None, Some(f), scope),
                        })
                        .unwrap_or_default();
                    if list.len() == instances.len() {
                        for (inst, (_, s)) in instances.iter_mut().zip(list.iter()) {
                            reevaluate(inst, raw, s);
                        }
                    }
                }
                unit.resources.extend(instances);
            }
            unit.edges.extend(parsed.edges.iter().cloned());
        }
        // Nested module calls, one pseudo resource per call for `module.x` references.
        let calls: Vec<(PathBuf, Vec<ModuleCall>)> = files
            .iter()
            .filter_map(|f| f.info().map(|i| (f.path.clone(), i.modules.clone())))
            .collect();
        for (caller, calls) in calls {
            for call in calls {
                self.instantiate(&caller, &call, scope, depth, chain, &mut unit);
            }
        }
        unit
    }

    fn defaults_for(&self, dir: &Path, scope_specials: &Scope) -> BTreeMap<String, Value> {
        let mut vars = BTreeMap::new();
        for (k, v) in &self.external.variables {
            vars.insert(k.clone(), v.clone());
        }
        let files = self.dir_files(dir);
        let defaults: Vec<(&String, &Expression)> = files
            .iter()
            .filter_map(|f| f.info())
            .flat_map(|info| info.var_defaults.iter())
            .collect();
        // Defaults may reference other variables; resolve in two passes.
        let mut scope = Scope {
            vars: BTreeMap::new(),
            specials: scope_specials.specials.clone(),
            ..Scope::default()
        };
        for (name, expr) in &defaults {
            let v = eval(expr, &scope).unwrap_or_else(|| crate::expr_to_value_raw(expr));
            vars.entry((*name).clone()).or_insert(v);
        }
        scope.vars = vars.clone();
        for (name, expr) in &defaults {
            if let Some(v) = eval(expr, &scope) {
                vars.insert((**name).clone(), v);
            }
        }
        vars
    }

    #[allow(clippy::too_many_arguments)]
    fn instantiate(
        &self,
        caller: &Path,
        call: &ModuleCall,
        scope: &Scope,
        depth: usize,
        chain: &[PathBuf],
        unit: &mut Unit,
    ) {
        let mut push_diag = |msg: String| {
            unit.diagnostics.push(Diagnostic {
                file: caller.to_path_buf(),
                line: call.line,
                message: msg,
            })
        };
        let Some(source) = call.source.as_deref() else {
            push_diag(format!(
                "module \"{}\" has no literal source; module not expanded",
                call.name
            ));
            return;
        };
        if !is_local_source(source) {
            push_diag(format!(
                "module \"{}\" source \"{source}\" is not local; registry and git modules are not loaded",
                call.name
            ));
            return;
        }
        let base = caller.parent().unwrap_or(Path::new("."));
        let dir = self.normalize(&base.join(source));
        if !dir.is_dir() {
            push_diag(format!(
                "module \"{}\" source \"{source}\" not found (looked in {}); module not expanded",
                call.name,
                dir.display()
            ));
            return;
        }
        if chain.contains(&dir) || depth > MAX_DEPTH {
            push_diag(format!(
                "module \"{}\" is recursive or nested too deeply; module not expanded",
                call.name
            ));
            return;
        }
        let insts: Vec<(String, Scope)> =
            match instances(call.count.as_ref(), call.for_each.as_ref(), scope) {
                Instances::List(list) => list
                    .into_iter()
                    .map(|(suffix, s)| (format!("{}{suffix}", call.name), s))
                    .collect(),
                Instances::Unknown | Instances::Single => vec![(call.name.clone(), scope.clone())],
            };
        for (label, inst_scope) in insts {
            let mut child = Scope {
                vars: self.defaults_for(&dir, &inst_scope),
                specials: inst_scope.specials.clone(),
                ..Scope::default()
            };
            for (name, expr) in &call.inputs {
                let v = eval(expr, &inst_scope).unwrap_or_else(|| crate::expr_to_value_raw(expr));
                child.vars.insert(name.clone(), v);
            }
            let mut next_chain = chain.to_vec();
            next_chain.push(dir.clone());
            let mut inner = self.module_unit(&dir, &child, depth + 1, &next_chain);
            let prefix = format!("module.{label}.");
            if inner.resources.is_empty() && self.dir_files(&dir).is_empty() {
                unit.diagnostics.push(Diagnostic {
                    file: caller.to_path_buf(),
                    line: call.line,
                    message: format!(
                        "module \"{}\" source \"{source}\" has no Terraform files",
                        call.name
                    ),
                });
            }
            for mut r in inner.resources.drain(..) {
                r.name = format!("{prefix}{}", r.name);
                unit.resources.push(r);
            }
            for e in inner.edges.drain(..) {
                unit.edges.push(prefix_edge(e, &prefix));
            }
            unit.diagnostics.append(&mut inner.diagnostics);
            // A module instance is a graph node so `module.x` references resolve.
            let pseudo = Resource {
                framework: rustmaninoff_ir::Framework::Terraform,
                kind: rustmaninoff_ir::ResourceKind::Managed,
                resource_type: MODULE_TYPE.into(),
                name: format!("module.{label}"),
                attributes: Value::Object(BTreeMap::new()),
                file: caller.to_path_buf(),
                start_line: call.line,
                end_line: call.line,
                skips: Vec::new(),
            };
            let from = ResourceRef::new(MODULE_TYPE, format!("module.{label}"))
                .with_file(caller.to_path_buf());
            for r in unit
                .resources
                .iter()
                .filter(|r| r.name.starts_with(&prefix) && r.resource_type != MODULE_TYPE)
            {
                unit.edges.push(Edge::new(
                    from.clone(),
                    ResourceRef::new(r.resource_type.clone(), r.name.clone()),
                    EdgeKind::References,
                ));
            }
            unit.resources.push(pseudo);
        }
    }
}

fn instantiate_root(scan: &Scan<'_>, dir: &Path, calls: &[(PathBuf, ModuleCall)]) -> Unit {
    let mut unit = Unit {
        resources: Vec::new(),
        edges: Vec::new(),
        diagnostics: Vec::new(),
    };
    let root_scope = Scope {
        vars: scan.defaults_for(dir, &Scope::default()),
        specials: Vec::new(),
        ..Scope::default()
    };
    for (caller, call) in calls {
        scan.instantiate(
            caller,
            call,
            &root_scope,
            1,
            &[dir.to_path_buf()],
            &mut unit,
        );
    }
    unit
}

fn prefix_edge(mut edge: Edge, prefix: &str) -> Edge {
    edge.from.name = format!("{prefix}{}", edge.from.name);
    edge.to.name = format!("{prefix}{}", edge.to.name);
    edge
}

fn body_value(body: &Body, scope: &Scope) -> Value {
    let mut map = BTreeMap::new();
    for attribute in body.attributes() {
        let key = attribute.key();
        if matches!(
            key,
            "count" | "for_each" | "depends_on" | "provider" | "lifecycle"
        ) {
            continue;
        }
        map.insert(key.to_string(), eval_scoped(attribute.expr(), scope));
    }
    let mut blocks: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut unknown_dynamic = Vec::new();
    for block in body.blocks() {
        if block.identifier() == "dynamic" {
            let name = block
                .labels()
                .first()
                .map(|l| l.as_str().to_string())
                .unwrap_or_else(|| "dynamic".to_string());
            match dynamic_blocks(block, scope) {
                Some(items) => blocks.entry(name).or_default().extend(items),
                None => unknown_dynamic.push(name),
            }
            continue;
        }
        blocks
            .entry(block.identifier().to_string())
            .or_default()
            .push(body_value(block.body(), scope));
    }
    finish_blocks(&mut map, blocks, unknown_dynamic);
    Value::Object(map)
}

/// Insert nested blocks; a dynamic block whose for_each is unknown stays unknown
/// unless static blocks of the same name exist.
pub(crate) fn finish_blocks(
    map: &mut BTreeMap<String, Value>,
    blocks: BTreeMap<String, Vec<Value>>,
    unknown_dynamic: Vec<String>,
) {
    for (name, items) in blocks {
        map.insert(name, Value::Array(items));
    }
    for name in unknown_dynamic {
        map.entry(name).or_insert_with(|| Value::Unknown {
            expr: "dynamic".into(),
        });
    }
}

/// Generate the nested blocks of a dynamic block when its for_each is statically
/// known. None keeps the block unknown.
fn dynamic_blocks(block: &hcl::structure::Block, scope: &Scope) -> Option<Vec<Value>> {
    let body = block.body();
    let mut iterator = block.labels().first()?.as_str().to_string();
    let mut for_each = None;
    for attribute in body.attributes() {
        match attribute.key() {
            "for_each" => for_each = Some(eval_scoped(attribute.expr(), scope)),
            "iterator" => match attribute.expr() {
                Expression::Variable(v) => iterator = v.as_str().to_string(),
                _ => return None,
            },
            _ => {}
        }
    }
    let content = body.blocks().find(|b| b.identifier() == "content")?;
    let pairs: Vec<(Value, Value)> = match for_each? {
        Value::Array(items) => items
            .into_iter()
            .enumerate()
            .map(|(i, v)| (Value::Number(i.into()), v))
            .collect(),
        Value::Object(map) => map
            .into_iter()
            .map(|(k, v)| (Value::String(k), v))
            .collect(),
        Value::Null => Vec::new(),
        _ => return None,
    };
    Some(
        pairs
            .into_iter()
            .map(|(key, value)| {
                let mut inner = scope.clone();
                let mut it = BTreeMap::new();
                it.insert("key".to_string(), key);
                it.insert("value".to_string(), value);
                inner.iterators.push((iterator.clone(), Value::Object(it)));
                body_value(content.body(), &inner)
            })
            .collect(),
    )
}

/// Dynamic block expansion for a file scanned without module or instance scope.
pub(crate) fn dynamic_with_ctx(
    block: &hcl::structure::Block,
    ctx: &EvalContext,
) -> Option<Vec<Value>> {
    let scope = Scope {
        vars: ctx.variables.clone(),
        locals: ctx.locals.clone(),
        ..Scope::default()
    };
    dynamic_blocks(block, &scope)
}

/// Evaluate with the instance scope; fall back to the parser's own conversion.
fn eval_scoped(expr: &Expression, scope: &Scope) -> Value {
    if let Some(v) = eval(expr, scope) {
        return v;
    }
    match expr {
        Expression::Array(items) => {
            Value::Array(items.iter().map(|i| eval_scoped(i, scope)).collect())
        }
        Expression::Object(obj) => {
            let mut map = BTreeMap::new();
            for (k, v) in obj.iter() {
                let key = match k {
                    hcl::expr::ObjectKey::Identifier(id) => id.as_str().to_string(),
                    hcl::expr::ObjectKey::Expression(Expression::String(s)) => s.clone(),
                    _ => return crate::expr_to_value_raw(expr),
                };
                map.insert(key, eval_scoped(v, scope));
            }
            Value::Object(map)
        }
        Expression::Parenthesis(inner) => eval_scoped(inner, scope),
        Expression::FuncCall(call)
            if call.name.name.as_str() == "jsonencode" && !call.args.is_empty() =>
        {
            eval_scoped(&call.args[0], scope)
        }
        Expression::FuncCall(call)
            if !call.expand_final && crate::funcs::supported(call.name.name.as_str()) =>
        {
            let args: Vec<Value> = call.args.iter().map(|a| eval_scoped(a, scope)).collect();
            crate::funcs::call(call.name.name.as_str(), &args).unwrap_or_else(|| Value::Unknown {
                expr: call.name.name.to_string(),
            })
        }
        Expression::Conditional(c) => match eval_scoped(&c.cond_expr, scope) {
            Value::Bool(true) => eval_scoped(&c.true_expr, scope),
            Value::Bool(false) => eval_scoped(&c.false_expr, scope),
            _ => Value::Unknown {
                expr: "conditional".into(),
            },
        },
        Expression::Operation(op) => eval_operation(op, scope),
        Expression::String(text) => template_scoped(text, scope),
        Expression::TemplateExpr(t) => {
            let raw = match t.as_ref() {
                hcl::expr::TemplateExpr::QuotedString(s) => s.clone(),
                hcl::expr::TemplateExpr::Heredoc(h) => h.template.clone(),
            };
            template_scoped(&raw, scope)
        }
        other => crate::expr_to_value_with_ctx(other, &EvalContext::default()),
    }
}

fn template_scoped(text: &str, scope: &Scope) -> Value {
    if !text.contains("${") {
        return Value::string(text.to_string());
    }
    if let Some(inner) = whole_interpolation(text) {
        if let Some(expr) = parse_expr(inner) {
            let v = eval_scoped(&expr, scope);
            if !matches!(v, Value::Unknown { .. }) {
                return v;
            }
        }
        return Value::Unknown {
            expr: "interpolation".into(),
        };
    }
    // Partial interpolation: substitute what resolves, otherwise unknown.
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Value::Unknown {
                expr: "interpolation".into(),
            };
        };
        let piece = parse_expr(after[..end].trim()).map(|e| eval_scoped(&e, scope));
        match piece {
            Some(Value::String(s)) => out.push_str(&s),
            Some(Value::Number(n)) => out.push_str(&n.to_string()),
            Some(Value::Bool(b)) => out.push_str(if b { "true" } else { "false" }),
            _ => {
                return Value::Unknown {
                    expr: "interpolation".into(),
                }
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Value::string(out)
}

/// Parse an interpolation body as an expression.
fn parse_expr(text: &str) -> Option<Expression> {
    text.parse::<Expression>()
        .ok()
        .or_else(|| hcl::from_str::<Expression>(text).ok())
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn eval_operation(op: &hcl::expr::Operation, scope: &Scope) -> Value {
    use hcl::expr::{BinaryOperator as B, Operation, UnaryOperator as U};
    let unknown = || Value::Unknown {
        expr: "expression".into(),
    };
    match op {
        Operation::Unary(u) => {
            let v = eval_scoped(&u.expr, scope);
            match u.operator {
                U::Not => match v {
                    Value::Bool(b) => Value::Bool(!b),
                    _ => unknown(),
                },
                U::Neg => match num(&v) {
                    Some(n) => serde_json::Number::from_f64(-n)
                        .map(Value::Number)
                        .unwrap_or_else(unknown),
                    None => unknown(),
                },
            }
        }
        Operation::Binary(b) => {
            let l = eval_scoped(&b.lhs_expr, scope);
            if matches!(b.operator, B::And) && l == Value::Bool(false) {
                return Value::Bool(false);
            }
            if matches!(b.operator, B::Or) && l == Value::Bool(true) {
                return Value::Bool(true);
            }
            let r = eval_scoped(&b.rhs_expr, scope);
            let both_known =
                !matches!(l, Value::Unknown { .. }) && !matches!(r, Value::Unknown { .. });
            match b.operator {
                B::Eq => {
                    if both_known {
                        Value::Bool(l == r)
                    } else {
                        unknown()
                    }
                }
                B::NotEq => {
                    if both_known {
                        Value::Bool(l != r)
                    } else {
                        unknown()
                    }
                }
                B::And => match (l, r) {
                    (Value::Bool(a), Value::Bool(b)) => Value::Bool(a && b),
                    _ => unknown(),
                },
                B::Or => match (l, r) {
                    (Value::Bool(a), Value::Bool(b)) => Value::Bool(a || b),
                    _ => unknown(),
                },
                B::Less | B::LessEq | B::Greater | B::GreaterEq => match (num(&l), num(&r)) {
                    (Some(a), Some(c)) => Value::Bool(match b.operator {
                        B::Less => a < c,
                        B::LessEq => a <= c,
                        B::Greater => a > c,
                        _ => a >= c,
                    }),
                    _ => unknown(),
                },
                B::Plus | B::Minus | B::Mul | B::Div | B::Mod => match (num(&l), num(&r)) {
                    (Some(a), Some(c)) => {
                        let v = match b.operator {
                            B::Plus => a + c,
                            B::Minus => a - c,
                            B::Mul => a * c,
                            B::Div if c != 0.0 => a / c,
                            B::Mod if c != 0.0 => a % c,
                            _ => return unknown(),
                        };
                        if v.fract() == 0.0 && v.abs() < 9e15 {
                            Value::Number((v as i64).into())
                        } else {
                            serde_json::Number::from_f64(v)
                                .map(Value::Number)
                                .unwrap_or_else(unknown)
                        }
                    }
                    _ => unknown(),
                },
            }
        }
    }
}

/// Replace a resource's attributes with values evaluated in `scope`, keeping parser
/// normalizations (security group rule `type`).
fn reevaluate(resource: &mut Resource, raw: Option<&Body>, scope: &Scope) {
    let Some(body) = raw else {
        substitute(&mut resource.attributes, scope);
        return;
    };
    let mut value = body_value(body, scope);
    crate::normalize_tree(&mut value);
    if resource.kind == rustmaninoff_ir::ResourceKind::Managed {
        if resource.resource_type == "aws_vpc_security_group_ingress_rule" {
            crate::insert_type(&mut value, "ingress");
        } else if resource.resource_type == "aws_vpc_security_group_egress_rule" {
            crate::insert_type(&mut value, "egress");
        }
    }
    resource.attributes = value;
}

fn instances_scopes(
    count: Option<&Expression>,
    for_each: Option<&Expression>,
    scope: &Scope,
) -> Vec<(String, Scope)> {
    match instances(count, for_each, scope) {
        Instances::List(list) => list,
        Instances::Unknown | Instances::Single => Vec::new(),
    }
}

fn expand_resource(
    resource: Resource,
    expansion: Option<&Expansion>,
    scope: &Scope,
) -> Vec<Resource> {
    let Some(expansion) = expansion else {
        return vec![resource];
    };
    let (count, for_each) = match expansion {
        Expansion::Count(e) => (Some(e), None),
        Expansion::ForEach(e) => (None, Some(e)),
    };
    match instances(count, for_each, scope) {
        Instances::List(list) => list
            .into_iter()
            .map(|(suffix, _s)| {
                let mut r = resource.clone();
                r.name = format!("{}{suffix}", resource.name);
                r
            })
            .collect(),
        Instances::Unknown | Instances::Single => vec![resource],
    }
}

fn base_name(name: &str) -> &str {
    // Strip instance suffixes that belong to this resource, keeping module prefixes.
    let tail = name.rsplit('.').next().unwrap_or(name);
    match tail.find('[') {
        Some(i) => &name[..name.len() - tail.len() + i],
        None => name,
    }
}

/// Expand local modules, `count` and `for_each`, then link `var` / `local` / `module` references.
pub fn expand_scan(
    files: &[(PathBuf, String)],
    outputs: &mut Vec<ParseOutput>,
    external: &EvalContext,
) {
    let _guard = BodyCacheGuard;
    if files.len() != outputs.len() {
        return;
    }
    let infos: Vec<Option<FileInfo>> = files.iter().map(|(p, s)| collect(p, s)).collect();
    let any_modules = infos.iter().flatten().any(|i| !i.modules.is_empty());
    let any_expand = infos.iter().flatten().any(|i| !i.expansions.is_empty());
    let any_refs = infos.iter().flatten().any(|i| !i.refs.is_empty());
    if !(any_modules || any_expand || any_refs) {
        return;
    }
    let scan = Scan {
        external,
        cache: std::sync::Mutex::new(HashMap::new()),
        dirs: std::sync::Mutex::new(HashMap::new()),
    };

    // Group discovered files by directory.
    let mut dirs: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (i, (path, _)) in files.iter().enumerate() {
        if is_tf(path) {
            dirs.entry(scan.normalize(path.parent().unwrap_or(Path::new("."))))
                .or_default()
                .push(i);
        }
    }

    // Called module directories (local sources) and whether any caller is a root.
    let mut called: HashSet<PathBuf> = HashSet::new();
    let mut calls_by_dir: HashMap<PathBuf, Vec<(PathBuf, ModuleCall)>> = HashMap::new();
    for (dir, idx) in &dirs {
        for &i in idx {
            if let Some(info) = infos[i].as_ref() {
                for call in &info.modules {
                    calls_by_dir
                        .entry(dir.clone())
                        .or_default()
                        .push((files[i].0.clone(), call.clone()));
                    if let Some(src) = call.source.as_deref().filter(|s| is_local_source(s)) {
                        let target = scan.normalize(&dir.join(src));
                        if target.is_dir() {
                            called.insert(target.clone());
                            // Nested module dirs are reached through instantiation.
                            let mut stack = vec![target];
                            while let Some(d) = stack.pop() {
                                for f in scan.dir_files(&d).iter() {
                                    if let Some(info) = f.info() {
                                        for c in &info.modules {
                                            if let Some(s) =
                                                c.source.as_deref().filter(|s| is_local_source(s))
                                            {
                                                let t = scan.normalize(&d.join(s));
                                                if t.is_dir() && called.insert(t.clone()) {
                                                    stack.push(t);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let root_dirs: Vec<PathBuf> = dirs
        .keys()
        .filter(|d| !called.contains(*d))
        .cloned()
        .collect();
    let mut appended = ParseOutput::default();
    // Module calls per root directory, instantiated in parallel and appended in root order.
    let mut units: Vec<Option<Unit>> = (0..root_dirs.len()).map(|_| None).collect();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(root_dirs.len().max(1));
    let parallel = threads > 1
        && root_dirs
            .iter()
            .filter(|d| calls_by_dir.get(*d).map(|c| !c.is_empty()).unwrap_or(false))
            .count()
            > 1;

    if any_modules || any_expand {
        for (dir_index, dir) in root_dirs.iter().enumerate() {
            let idx = &dirs[dir];
            // Root resources: expand count / for_each in place.
            for &i in idx {
                let Some(info) = infos[i].as_ref() else {
                    continue;
                };
                if info.expansions.is_empty() {
                    continue;
                }
                let scope = Scope {
                    vars: scan.defaults_for(dir, &Scope::default()),
                    specials: Vec::new(),
                    ..Scope::default()
                };
                let mut resources = Vec::new();
                let raw = raw_bodies(&files[i].0, &files[i].1);
                for mut resource in outputs[i].resources.drain(..) {
                    let key = (resource.resource_type.clone(), resource.name.clone());
                    let body = raw.get(&key);
                    let expansion = info.expansions.get(&key).cloned();
                    let list = match expansion.as_ref() {
                        Some(Expansion::Count(c)) => instances_scopes(Some(c), None, &scope),
                        Some(Expansion::ForEach(f)) => instances_scopes(None, Some(f), &scope),
                        None => Vec::new(),
                    };
                    if expansion.is_none() {
                        if body.is_some() && mentions_scope(body) {
                            reevaluate(&mut resource, body, &scope);
                        }
                        resources.push(resource);
                        continue;
                    }
                    let mut instances = expand_resource(resource, expansion.as_ref(), &scope);
                    if list.len() == instances.len() {
                        for (inst, (_, s)) in instances.iter_mut().zip(list.iter()) {
                            reevaluate(inst, body, s);
                        }
                    }
                    resources.extend(instances);
                }
                outputs[i].resources = resources;
            }
            if !parallel {
                if let Some(calls) = calls_by_dir.get(dir) {
                    units[dir_index] = Some(instantiate_root(&scan, dir, calls));
                }
            }
        }
        if parallel {
            let scan_ref = &scan;
            let calls_ref = &calls_by_dir;
            let roots_ref = &root_dirs;
            let next = std::sync::atomic::AtomicUsize::new(0);
            let results: std::sync::Mutex<Vec<(usize, Unit)>> = std::sync::Mutex::new(Vec::new());
            std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(dir) = roots_ref.get(i) else { break };
                        if let Some(calls) = calls_ref.get(dir) {
                            let unit = instantiate_root(scan_ref, dir, calls);
                            results
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push((i, unit));
                        }
                    });
                }
            });
            for (i, unit) in results.into_inner().unwrap_or_else(|e| e.into_inner()) {
                units[i] = Some(unit);
            }
        }
        for unit in units.into_iter().flatten() {
            appended.resources.extend(unit.resources);
            appended.edges.extend(unit.edges);
            appended.diagnostics.extend(unit.diagnostics);
        }
        // Module directories: replace standalone copies with the instantiated ones.
        if !called.is_empty() {
            let mut called_files: HashMap<PathBuf, usize> = HashMap::new();
            for dir in called.iter() {
                let Some(idx) = dirs.get(dir) else { continue };
                for &i in idx {
                    called_files.insert(files[i].0.clone(), i);
                    outputs[i]
                        .resources
                        .retain(|r| r.framework != rustmaninoff_ir::Framework::Terraform);
                    outputs[i].edges.clear();
                }
            }
            let mut kept: Vec<Resource> = Vec::with_capacity(appended.resources.len());
            for r in appended.resources.drain(..) {
                match called_files.get(&r.file) {
                    Some(&i) if r.resource_type != MODULE_TYPE => outputs[i].resources.push(r),
                    _ => kept.push(r),
                }
            }
            appended.resources = kept;
            let mut kept_edges: Vec<Edge> = Vec::with_capacity(appended.edges.len());
            for e in appended.edges.drain(..) {
                match e.from.file.as_ref().and_then(|f| called_files.get(f)) {
                    Some(&i) => outputs[i].edges.push(e),
                    None => kept_edges.push(e),
                }
            }
            appended.edges = kept_edges;
        }
        // Root files that call modules which were never expanded still report diagnostics.
        outputs.push(appended);
    }

    if any_refs || any_modules {
        link_symbol_refs(files, outputs, &infos, &dirs, &root_dirs);
    }
    // Drop pseudo module nodes: they only exist to anchor edges.
    let module_nodes: HashSet<String> = outputs
        .iter()
        .flat_map(|o| o.resources.iter())
        .filter(|r| r.resource_type == MODULE_TYPE)
        .map(|r| r.name.clone())
        .collect();
    let _ = module_nodes;
}

/// Edges from resources that reference `var.x`, `local.x` or `module.m` to the resources those
/// symbols point at (directly or through another local).
fn link_symbol_refs(
    files: &[(PathBuf, String)],
    outputs: &mut [ParseOutput],
    infos: &[Option<FileInfo>],
    dirs: &BTreeMap<PathBuf, Vec<usize>>,
    root_dirs: &[PathBuf],
) {
    let mut known: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for o in outputs.iter() {
        for r in &o.resources {
            known
                .entry(base_name(&r.name).to_string())
                .or_default()
                .push((r.resource_type.clone(), r.name.clone()));
        }
    }
    let mut additions: Vec<(ResourceRef, ResourceRef)> = Vec::new();
    for dir in root_dirs {
        let Some(idx) = dirs.get(dir) else { continue };
        // Directory-wide symbol table.
        let mut var_defaults: HashMap<String, Expression> = HashMap::new();
        let mut locals: HashMap<String, Expression> = HashMap::new();
        for &i in idx {
            if let Some(info) = infos[i].as_ref() {
                var_defaults.extend(info.var_defaults.clone());
                locals.extend(info.locals.clone());
            }
        }
        let mut targets_of_symbol: HashMap<SymRef, Vec<(String, String)>> = HashMap::new();
        for (name, expr) in &var_defaults {
            let mut refs = Vec::new();
            let mut direct = Vec::new();
            collect_resource_refs(expr, &mut direct);
            collect_sym_refs(expr, &mut refs);
            let mut all = direct;
            resolve_syms(&refs, &var_defaults, &locals, &mut all, 0);
            targets_of_symbol.insert(SymRef::Var(name.clone()), all);
        }
        for (name, expr) in &locals {
            let mut refs = Vec::new();
            let mut direct = Vec::new();
            collect_resource_refs(expr, &mut direct);
            collect_sym_refs(expr, &mut refs);
            let mut all = direct;
            resolve_syms(&refs, &var_defaults, &locals, &mut all, 0);
            targets_of_symbol.insert(SymRef::Local(name.clone()), all);
        }
        for &i in idx {
            let Some(info) = infos[i].as_ref() else {
                continue;
            };
            for ((rtype, name), refs) in &info.refs {
                let instances: Vec<String> = outputs[i]
                    .resources
                    .iter()
                    .filter(|r| r.resource_type == *rtype && base_name(&r.name) == name)
                    .map(|r| r.name.clone())
                    .collect();
                for from_name in instances {
                    for sym in refs {
                        let targets: Vec<(String, String)> = match sym {
                            SymRef::Module(m) => known
                                .values()
                                .flat_map(|v| v.iter())
                                .filter(|(_, n)| {
                                    n.starts_with(&format!("module.{m}."))
                                        || n.starts_with(&format!("module.{m}["))
                                })
                                .filter(|(t, _)| t != MODULE_TYPE)
                                .cloned()
                                .collect(),
                            other => targets_of_symbol.get(other).cloned().unwrap_or_default(),
                        };
                        for (t, n) in targets {
                            let names: Vec<String> = known
                                .get(&n)
                                .map(|v| {
                                    v.iter()
                                        .filter(|(tt, _)| *tt == t)
                                        .map(|(_, nn)| nn.clone())
                                        .collect()
                                })
                                .unwrap_or_default();
                            for target_name in names {
                                additions.push((
                                    ResourceRef::new(rtype.clone(), from_name.clone())
                                        .with_file(files[i].0.clone()),
                                    ResourceRef::new(t.clone(), target_name),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(first) = outputs.first_mut() {
        for (from, to) in additions {
            if from.resource_type == to.resource_type && from.name == to.name {
                continue;
            }
            let exists = outputs_have_edge(first, &from, &to);
            if !exists {
                first.edges.push(Edge::new(from, to, EdgeKind::References));
            }
        }
    }
}

fn outputs_have_edge(output: &ParseOutput, from: &ResourceRef, to: &ResourceRef) -> bool {
    output.edges.iter().any(|e| {
        e.from.resource_type == from.resource_type
            && e.from.name == from.name
            && e.to.resource_type == to.resource_type
            && e.to.name == to.name
    })
}

fn resolve_syms(
    refs: &[SymRef],
    vars: &HashMap<String, Expression>,
    locals: &HashMap<String, Expression>,
    out: &mut Vec<(String, String)>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    for sym in refs {
        let expr = match sym {
            SymRef::Var(n) => vars.get(n),
            SymRef::Local(n) => locals.get(n),
            SymRef::Module(_) => None,
        };
        if let Some(expr) = expr {
            collect_resource_refs(expr, out);
            let mut nested = Vec::new();
            collect_sym_refs(expr, &mut nested);
            resolve_syms(&nested, vars, locals, out, depth + 1);
        }
    }
}

fn collect_resource_refs(expr: &Expression, out: &mut Vec<(String, String)>) {
    let mut push = |t: String, n: String| {
        if !out.contains(&(t.clone(), n.clone())) {
            out.push((t, n));
        }
    };
    match expr {
        Expression::Traversal(t) => {
            if let Expression::Variable(v) = &t.expr {
                let root = v.as_str();
                let attrs: Vec<&str> = t
                    .operators
                    .iter()
                    .map_while(|op| match op {
                        TraversalOperator::GetAttr(id) => Some(id.as_str()),
                        _ => None,
                    })
                    .collect();
                if root == "data" && attrs.len() >= 2 {
                    push(format!("data.{}", attrs[0]), attrs[1].to_string());
                } else if !matches!(
                    root,
                    "var" | "local" | "module" | "path" | "terraform" | "each" | "count" | "self"
                ) && !attrs.is_empty()
                {
                    push(root.to_string(), attrs[0].to_string());
                }
            }
            collect_resource_refs(&t.expr, out);
        }
        Expression::TemplateExpr(t) => {
            let raw = match t.as_ref() {
                hcl::expr::TemplateExpr::QuotedString(s) => s.clone(),
                hcl::expr::TemplateExpr::Heredoc(h) => h.template.clone(),
            };
            if let Ok(e) = hcl::from_str::<Expression>(&format!("\"{}\"", raw.replace('"', "\\\"")))
            {
                let _ = e;
            }
            let mut rest = raw.as_str();
            while let Some(start) = rest.find("${") {
                let after = &rest[start + 2..];
                let Some(end) = after.find('}') else { break };
                if let Ok(inner) = hcl::from_str::<Expression>(after[..end].trim()) {
                    collect_resource_refs(&inner, out);
                }
                rest = &after[end + 1..];
            }
        }
        Expression::Array(items) => items.iter().for_each(|i| collect_resource_refs(i, out)),
        Expression::Object(obj) => obj.iter().for_each(|(_, v)| collect_resource_refs(v, out)),
        Expression::Parenthesis(inner) => collect_resource_refs(inner, out),
        Expression::Conditional(c) => {
            collect_resource_refs(&c.true_expr, out);
            collect_resource_refs(&c.false_expr, out);
        }
        Expression::FuncCall(call) => call.args.iter().for_each(|a| collect_resource_refs(a, out)),
        _ => {}
    }
}

struct BodyCacheGuard;

impl Drop for BodyCacheGuard {
    fn drop(&mut self) {
        *bodies() = None;
    }
}
