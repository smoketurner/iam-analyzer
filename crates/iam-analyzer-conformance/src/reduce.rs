//! Makes a question smaller, one piece at a time.

use serde_json::Value;

use crate::Simulation;

/// A place in a JSON document.
#[derive(Debug, Clone)]
enum Step {
    Key(String),
    Index(usize),
}

impl Simulation {
    /// This question with one piece removed, in every way that can still be
    /// asked. Larger pieces come first.
    pub(crate) fn smaller(&self) -> Vec<Self> {
        let Ok(document) = serde_json::to_value(self) else {
            return Vec::new();
        };
        let mut pieces = Vec::new();
        Self::pieces(&document, &mut Vec::new(), &mut pieces);
        pieces.sort_by_key(Vec::len);

        let mut smaller = Vec::new();
        for piece in pieces {
            let mut document = document.clone();
            Self::remove(&mut document, &piece);
            let Ok(simulation) = serde_json::from_value::<Self>(document) else {
                continue;
            };
            if simulation.policies_are_valid() && simulation.check().is_ok() {
                smaller.push(simulation);
            }
        }
        smaller
    }

    /// The path of every array element, of every optional policy, and of every
    /// condition, operator and key.
    fn pieces(value: &Value, path: &mut Vec<Step>, pieces: &mut Vec<Vec<Step>>) {
        match value {
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    path.push(Step::Index(index));
                    pieces.push(path.clone());
                    Self::pieces(item, path, pieces);
                    path.pop();
                }
            }
            Value::Object(fields) => {
                let in_condition = path
                    .iter()
                    .any(|step| matches!(step, Step::Key(key) if key == "Condition"));
                for (key, field) in fields {
                    path.push(Step::Key(key.clone()));
                    if in_condition
                        || matches!(key.as_str(), "Condition" | "boundary" | "resource_policy")
                    {
                        pieces.push(path.clone());
                    }
                    Self::pieces(field, path, pieces);
                    path.pop();
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }

    /// Remove the piece at `path`, and the arrays and objects in a policy or in
    /// the SCP levels that this leaves empty.
    fn remove(value: &mut Value, path: &[Step]) {
        let Some((step, rest)) = path.split_first() else {
            return;
        };
        let emptied = |child: &Value| match child {
            Value::Array(items) => items.is_empty(),
            Value::Object(fields) => fields.is_empty(),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
        };
        match (value, step) {
            (Value::Array(items), Step::Index(index)) => {
                if let Some(child) = items.get_mut(*index) {
                    Self::remove(child, rest);
                    if rest.is_empty() || emptied(child) {
                        items.remove(*index);
                    }
                }
            }
            (Value::Object(fields), Step::Key(key)) => {
                if let Some(child) = fields.get_mut(key) {
                    Self::remove(child, rest);
                    if rest.is_empty() || (emptied(child) && key != "identity") {
                        fields.remove(key);
                    }
                }
            }
            (_, _) => {}
        }
    }
}
