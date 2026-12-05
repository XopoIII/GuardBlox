//! The abstract state at one program point.
//!
//! Two maps are kept separately because they answer different questions:
//!
//! - `values` is a may-analysis. A binding is tainted if any path tainted it.
//! - `sanitizers` is a must-analysis. A binding is sanitized only if every path
//!   that reaches the point applied the check. Joining two states intersects the
//!   sanitizer sets.

use std::collections::{BTreeMap, BTreeSet};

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
    /// The handler's player parameter. Every path under it is owned by that player.
    player: Option<Binding>,
    /// Interprocedural return summaries, keyed by the callee name.
    summaries: BTreeMap<String, TaintValue>,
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

    /// Mark the handler's player parameter. Every path under it belongs to the player.
    pub fn set_player(&mut self, player: Binding) {
        self.player = Some(player);
    }

    /// The handler's player parameter, if one was set.
    #[must_use]
    pub fn player(&self) -> Option<&Binding> {
        self.player.as_ref()
    }

    /// Install the interprocedural return summaries for this function.
    pub fn set_summaries(&mut self, summaries: BTreeMap<String, TaintValue>) {
        self.summaries = summaries;
    }

    /// The return summary of a callee, if one was computed.
    #[must_use]
    pub fn summary(&self, name: &str) -> Option<TaintValue> {
        self.summaries.get(name).copied()
    }

    /// Whether a binding is the player parameter or a field under it.
    #[must_use]
    pub fn is_player_path(&self, binding: &Binding) -> bool {
        self.player.as_ref().is_some_and(|player| {
            binding == player
                || binding
                    .as_str()
                    .strip_prefix(player.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    }

    /// Whether a binding is definitely the player's, directly or through a parent path.
    ///
    /// `local plot = Plots.get(player); plot.Items[id]` keeps the tag on `plot.Items`
    /// even though only `plot` was assigned. The check uses the must-fact, so a value
    /// that is self-owned on one branch and shared on another is not treated as owned.
    #[must_use]
    pub fn self_owned(&self, binding: &Binding) -> bool {
        if self.is_player_path(binding) {
            return true;
        }
        let mut current = binding.clone();
        loop {
            if self
                .get(&current)
                .tags
                .contains(crate::tags::Tags::SELF_OWNED_MUST)
            {
                return true;
            }
            let Some(parent) = current.parent() else {
                return false;
            };
            current = parent;
        }
    }

    /// Assign a value to a binding. A new assignment invalidates every check that
    /// was made about the old value.
    pub fn assign(&mut self, binding: &Binding, value: TaintValue) {
        if value.is_tainted() || !value.tags.is_empty() {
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
            // A property write says the container is tainted, not that the client chose
            // which instance it is. Keep only the value-shape tags; identity and
            // ownership belong to the value, not to the container.
            let inherited = TaintValue {
                level: crate::lattice::Taint::Maybe,
                tags: Tags::TABLE
                    | value.tags.without(
                        Tags::INSTANCE
                            | Tags::CLIENT_OWNED
                            | Tags::CLIENT_SELECTED
                            | Tags::SERVER_CHILDREN
                            | Tags::SELF_OWNED
                            | Tags::SELF_OWNED_MUST,
                    ),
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

        let bindings: BTreeSet<Binding> = self
            .values
            .keys()
            .chain(other.values.keys())
            .cloned()
            .collect();
        for binding in bindings {
            // A binding present in only one state is joined with `Clean`. This is what
            // drops `SELF_OWNED_MUST`: the other path did not prove it.
            let value = self.get(&binding).join(other.get(&binding));
            if value.is_tainted() || !value.tags.is_empty() {
                self.values.insert(binding, value);
            } else {
                self.values.remove(&binding);
            }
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

        if self.player.is_none() {
            self.player.clone_from(&other.player);
        }
        if self.summaries.is_empty() {
            self.summaries.clone_from(&other.summaries);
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

    #[test]
    fn a_selected_field_write_does_not_select_the_container() {
        let part = Binding::from("part");
        let cframe = part.field("CFrame");
        let mut state = State::default();

        state.assign(
            &cframe,
            TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED),
        );
        assert!(state.get(&part).is_tainted());
        assert!(!state.get(&part).tags.contains(Tags::CLIENT_SELECTED));
    }

    #[test]
    fn the_player_path_is_recognized_and_survives_a_join() {
        let mut state = State::default();
        state.set_player(Binding::from("player"));
        assert!(state.is_player_path(&Binding::from("player")));
        assert!(state.is_player_path(&Binding::from("player.Backpack")));
        assert!(!state.is_player_path(&Binding::from("player2")));

        state.join(&State::default());
        assert!(state.is_player_path(&Binding::from("player.Backpack")));

        let mut other = State::default();
        other.set_player(Binding::from("player"));
        state.join(&other);
        assert!(state.is_player_path(&Binding::from("player.Backpack")));
    }

    #[test]
    fn self_owned_is_inherited_by_a_field_path() {
        let mut state = State::default();
        state.assign(
            &Binding::from("plot"),
            TaintValue::tagged(Tags::INSTANCE | Tags::SELF),
        );

        assert!(state.self_owned(&Binding::from("plot")));
        assert!(state.self_owned(&Binding::from("plot.Items")));
        assert!(!state.self_owned(&Binding::from("other.Items")));
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::{Binding, State};
    use crate::lattice::TaintValue;
    use crate::tags::Tags;

    #[test]
    fn a_joined_self_and_server_binding_is_not_definitely_owned() {
        let binding = Binding::from("container");
        let mut then_state = State::default();
        then_state.assign(&binding, TaintValue::tagged(Tags::INSTANCE | Tags::SELF));
        let else_state = State::default();
        then_state.join(&else_state);

        assert!(!then_state.self_owned(&binding));
        assert!(
            !then_state
                .get(&binding)
                .tags
                .contains(Tags::SELF_OWNED_MUST)
        );
    }
}
