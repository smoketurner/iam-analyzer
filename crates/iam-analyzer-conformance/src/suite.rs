//! The corpus: suites of cases, as files.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{ContextEntry, ContextType, Error, Recordings, Simulation};

/// A policy in a case: written out, or the path of a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PolicySource {
    /// A fixture, relative to `crates/iam-analyzer/tests/fixtures`.
    Fixture(PathBuf),
    /// The policy document itself.
    Inline(Value),
}

/// The policies of a case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policies {
    /// Identity-based policies.
    pub identity: Vec<PolicySource>,
    /// The resource-based policy.
    pub resource: Option<PolicySource>,
    /// The permissions boundary.
    pub boundary: Option<PolicySource>,
    /// The SCPs at each level, from the organization root to the account.
    #[serde(default)]
    pub scps: Vec<Vec<PolicySource>>,
}

/// One request of a case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The action.
    pub action: String,
    /// The resource ARN.
    pub resource: String,
    /// The caller's ARN.
    #[serde(default = "Request::default_caller")]
    pub caller: String,
    /// The account that owns the resource, if it is not in the ARN and is not the
    /// caller's.
    pub resource_owner: Option<String>,
    /// Condition keys. A value is a boolean, number, string or an array of one of
    /// these; `{"date": ...}` and `{"ip": ...}` give the types JSON lacks.
    #[serde(default)]
    pub context: BTreeMap<String, Value>,
    /// Set when AWS and the engine are known to disagree: why that is accepted.
    pub known_difference: Option<String>,
}

impl Request {
    fn default_caller() -> String {
        "arn:aws:iam::111122223333:user/alice".to_string()
    }

    fn context_entry(key: &str, value: &Value) -> Result<ContextEntry, String> {
        use ContextType as Type;
        let (value, single, list) = match value {
            Value::Object(typed) => match typed.iter().next() {
                Some((name, value)) if name == "date" => (value, Type::Date, Type::DateList),
                Some((name, value)) if name == "ip" => (value, Type::Ip, Type::IpList),
                _ => return Err(format!("{key}: expected \"date\" or \"ip\"")),
            },
            value => {
                let first = value
                    .as_array()
                    .map_or(Some(value), |values| values.first());
                match first {
                    Some(Value::Bool(_)) => (value, Type::Boolean, Type::BooleanList),
                    Some(Value::Number(_)) => (value, Type::Numeric, Type::NumericList),
                    _ => (value, Type::String, Type::StringList),
                }
            }
        };
        let text = |value: &Value| match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let (kind, values) = match value {
            Value::Array(values) => (list, values.iter().map(text).collect()),
            value => (single, vec![text(value)]),
        };
        Ok(ContextEntry {
            key: key.to_string(),
            kind,
            values,
        })
    }
}

/// Policies, and requests to evaluate against them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// The AWS sentence this checks, with its URL, or what AWS leaves unsaid.
    pub source: String,
    /// The policies.
    pub policies: Policies,
    /// The requests, by name.
    pub requests: BTreeMap<String, Request>,
}

/// A file of cases, by name.
#[derive(Debug, Clone)]
pub struct Suite {
    /// The file's name without its extension.
    pub name: String,
    /// The cases.
    pub cases: BTreeMap<String, Case>,
    fixtures: PathBuf,
}

impl Suite {
    /// Every request of every case as `case/request`, ready to send.
    pub fn simulations(&self) -> Result<BTreeMap<String, (Simulation, &Request)>, Error> {
        let mut simulations = BTreeMap::new();
        for (case_name, case) in &self.cases {
            for (request_name, request) in &case.requests {
                let name = format!("{case_name}/{request_name}");
                let simulation = self.simulation(case, request).and_then(|simulation| {
                    simulation.check()?;
                    Ok(simulation)
                });
                let simulation = simulation.map_err(|message| Error::Case {
                    case: format!("{}: {name}", self.name),
                    message,
                })?;
                simulations.insert(name, (simulation, request));
            }
        }
        Ok(simulations)
    }

    fn simulation(&self, case: &Case, request: &Request) -> Result<Simulation, String> {
        let one = |source: &PolicySource| self.document(source);
        let list =
            |sources: &[PolicySource]| sources.iter().map(one).collect::<Result<Vec<_>, _>>();
        let policies = &case.policies;
        Ok(Simulation {
            caller: request.caller.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            resource_owner: request.resource_owner.clone(),
            context: request
                .context
                .iter()
                .map(|(key, value)| Request::context_entry(key, value))
                .collect::<Result<_, _>>()?,
            identity: list(&policies.identity)?,
            resource_policy: policies.resource.as_ref().map(one).transpose()?,
            boundary: policies.boundary.as_ref().map(one).transpose()?,
            scps: policies
                .scps
                .iter()
                .map(|l| list(l))
                .collect::<Result<_, _>>()?,
        })
    }

    fn document(&self, source: &PolicySource) -> Result<Value, String> {
        match source {
            PolicySource::Inline(document) => Ok(document.clone()),
            PolicySource::Fixture(path) => {
                Corpus::read(&self.fixtures.join(path)).map_err(|e| e.to_string())
            }
        }
    }
}

/// The directory of suites and recordings.
#[derive(Debug, Clone)]
pub struct Corpus {
    root: PathBuf,
    fixtures: PathBuf,
}

impl Default for Corpus {
    /// The corpus in this crate's source.
    fn default() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        Self {
            fixtures: root.join("../iam-analyzer/tests/fixtures"),
            root,
        }
    }
}

impl Corpus {
    /// Every suite, in order of name.
    pub fn suites(&self) -> Result<Vec<Suite>, Error> {
        let directory = self.root.join("suites");
        let io = |source| Error::Io {
            path: directory.clone(),
            source,
        };
        let mut paths = fs::read_dir(&directory)
            .and_then(|entries| {
                entries
                    .map(|e| e.map(|e| e.path()))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(io)?;
        paths.retain(|path| path.extension().is_some_and(|e| e == "json"));
        paths.sort();
        paths
            .into_iter()
            .map(|path| {
                Ok(Suite {
                    name: path
                        .file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into(),
                    cases: Self::read(&path)?,
                    fixtures: self.fixtures.clone(),
                })
            })
            .collect()
    }

    /// The recordings of a suite; empty if it has none yet.
    pub fn recordings(&self, suite: &Suite) -> Result<Recordings, Error> {
        let path = self.recordings_path(suite);
        if path.exists() {
            Self::read(&path)
        } else {
            Ok(Recordings::default())
        }
    }

    /// Replace the recordings of a suite.
    pub fn save(&self, suite: &Suite, recordings: &Recordings) -> Result<(), Error> {
        let path = self.recordings_path(suite);
        let json = serde_json::to_string_pretty(recordings).map_err(|source| Error::Json {
            path: path.clone(),
            source,
        })?;
        fs::write(&path, json + "\n").map_err(|source| Error::Io { path, source })
    }

    fn recordings_path(&self, suite: &Suite) -> PathBuf {
        self.root
            .join("recordings")
            .join(format!("{}.json", suite.name))
    }

    fn read<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
        let path = path.to_path_buf();
        let text = fs::read_to_string(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|source| Error::Json { path, source })
    }
}
