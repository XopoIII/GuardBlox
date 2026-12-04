//! The abstract state at one program point.
//!
//! Two maps are kept separately because they answer different questions:
//!
//! - `values` is a may-analysis. A binding is tainted if any path tainted it.
//! - `sanitizers` is a must-analysis. A binding is sanitized only if every path
//!   that reaches the point applied the check. Joining two states intersects the
//!   sanitizer sets.

use std::collections::BTreeMap;

use crate::lattice::TaintValue;
use crate::sanitizer::{Sanitizer, SanitizerSet};
use crate::tags::Tags;

/// A local, a parameter, or a dotted path such as `player.leaderstats.Coins`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Binding(String);

impl Binding {
    /// Build a binding from a name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Build a child binding, such as `player.Character`.
    #[must_use]
    pub fn field(&self, field: &str) -> Self {
        Self(format!("{}.{field}", self.0))
    }

    /// The binding as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The parent binding when this is a dotted path.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.0
            .rsplit_once('.')
            .map(|(parent, _)| Self(parent.to_owned()))
    }
}

impl From<&str> for Binding {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for Binding {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// The abstract state at one program point.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    values: BTreeMap<Binding, TaintValue>,
    sanitizers: BTreeMap<Binding, SanitizerSet>,
}

impl State {
    /// The value of a binding, or `Clean` when it was never seen.
    #[must_use]
    pub fn get(&self, binding: &Binding) -> TaintValue {
        self.values
            .get(binding)
            .copied()
            .unwrap_or(TaintValue::CLEAN)
    }

    /// Assign a value to a binding. A new assignment invalidates every check that
    /// was made about the old value.
    pub fn assign(&mut self, binding: &Binding, value: TaintValue) {
        if value.is_tainted() {
            self.values.insert(binding.clone(), value);
        } else {
            self.values.remove(binding);
        }
        self.sanitizers.remove(binding);

        // A tainted field makes the container tainted for a sink that receives the
        // container. This is deliberately coarse: without alias analysis, the parent
        // is the only sound summary we can keep.
        if value.is_tainted()
            && let Some(parent) = binding.parent()
        {
            // A property write says the container is tainted, not that the client
            // chose which instance it is. Keeping `INSTANCE`/`CLIENT_OWNED` here would
            // make `part.Position = client_number` look like a client-supplied Instance.
            let inherited = TaintValue {
                level: crate::lattice::Taint::Maybe,
                tags: Tags::TABLE
                    | value
                        .tags
                        .without(Tags::INSTANCE)
                        .without(Tags::CLIENT_OWNED),
            };
            let current = self.get(&parent);
            self.values.insert(parent, current.join(inherited));
        }
    }

    /// Copy the checks of one binding to another, for an assignment of the form
    /// `target = source`. The assignment itself already removed the old target checks.
    pub fn copy_sanitizers(&mut self, source: &Binding, target: &Binding) {
        if let Some(set) = self.sanitizers.get(source).copied() {
            self.sanitizers.insert(target.clone(), set);
        }
    }

    /// Mark a binding as checked by a sanitizer.
    pub fn sanitize(&mut self, binding: &Binding, sanitizer: Sanitizer) {
        self.sanitizers
            .entry(binding.clone())
            .or_default()
            .insert(sanitizer);
    }

    /// Whether the binding passed the check on every path that reaches this point.
    #[must_use]
    pub fn is_sanitized(&self, binding: &Binding, sanitizer: Sanitizer) -> bool {
        self.sanitizers
            .get(binding)
            .is_some_and(|set| set.contains(sanitizer))
    }

    /// Whether the binding or any of its fields passed the check.
    ///
    /// A saved profile is tainted through a field, so the check may be stored on
    /// `profile.Data.coins` while the sink receives `profile`.
    #[must_use]
    pub fn is_sanitized_any(&self, binding: &Binding, sanitizer: Sanitizer) -> bool {
        let prefix = format!("{}.", binding.as_str());
        self.sanitizers.iter().any(|(key, set)| {
            (key == binding || key.as_str().starts_with(&prefix)) && set.contains(sanitizer)
        })
    }

    /// The sanitizer set for a binding.
    #[must_use]
    pub fn sanitizers(&self, binding: &Binding) -> SanitizerSet {
        self.sanitizers
            .get(binding)
            .copied()
            .unwrap_or(SanitizerSet::EMPTY)
    }

    /// Remove every fact about a binding.
    pub fn clear(&mut self, binding: &Binding) {
        self.values.remove(binding);
        self.sanitizers.remove(binding);
    }

    /// Join another state into this one. Returns whether anything changed.
    ///
    /// Taint is unioned; sanitizers are intersected. A binding present in only one
    /// incoming state is tainted if that state tainted it, and is not sanitized,
    /// because the other path did not check it.
    pub fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();

        for (binding, value) in &other.values {
            let current = self.get(binding);
            self.values.insert(binding.clone(), current.join(*value));
        }

        let bindings: Vec<Binding> = self
            .sanitizers
            .keys()
            .chain(other.sanitizers.keys())
            .cloned()
            .collect();
        for binding in bindings {
            let intersection = self.sanitizers(&binding) & other.sanitizers(&binding);
            if intersection.is_empty() {
                self.sanitizers.remove(&binding);
            } else {
                self.sanitizers.insert(binding, intersection);
            }
        }

        *self != before
    }
}

#[cfg(test)]
mod tests {
    use super::{Binding, State};
    use crate::lattice::TaintValue;
    use crate::sanitizer::Sanitizer;
    use crate::tags::Tags;

    #[test]
    fn a_new_assignment_kills_the_old_taint() {
        let binding = Binding::from("amount");
        let mut state = State::default();

        state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
        assert!(state.get(&binding).is_tainted());

        state.assign(&binding, TaintValue::CLEAN);
        assert!(!state.get(&binding).is_tainted());
    }

    #[test]
    fn a_new_assignment_kills_the_old_sanitizer() {
        let binding = Binding::from("amount");
        let mut state = State::default();

        state.sanitize(&binding, Sanitizer::Finite);
        assert!(state.is_sanitized(&binding, Sanitizer::Finite));

        state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
        assert!(!state.is_sanitized(&binding, Sanitizer::Finite));
    }

    #[test]
    fn join_unions_taint_and_intersects_sanitizers() {
        let binding = Binding::from("amount");
        let mut left = State::default();
        left.assign(&binding, TaintValue::tainted(Tags::NUMBER));
        left.sanitize(&binding, Sanitizer::NotNan);

        let mut right = State::default();
        right.sanitize(&binding, Sanitizer::NotNan);
        right.sanitize(&binding, Sanitizer::Finite);

        left.join(&right);
        assert!(left.get(&binding).is_tainted());
        assert!(left.is_sanitized(&binding, Sanitizer::NotNan));
        assert!(!left.is_sanitized(&binding, Sanitizer::Finite));
    }

    #[test]
    fn a_tainted_field_taints_its_container() {
        let profile = Binding::from("profile");
        let coins = profile.field("Coins");
        let mut state = State::default();

        state.assign(&coins, TaintValue::tainted(Tags::NUMBER));
        assert!(state.get(&profile).is_tainted());
        assert!(state.get(&profile).tags.contains(Tags::TABLE));
    }
}
