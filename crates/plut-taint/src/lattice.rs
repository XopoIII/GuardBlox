//! The taint lattice.
//!
//! `Clean < Maybe < Tainted`. `join` is the least upper bound, so it is the value
//! at a merge of two control-flow paths. The lattice is finite, which is what makes
//! the worklist terminate without a widening operator.

use crate::tags::Tags;

/// How much of a value may be controlled by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Taint {
    /// No client-controlled data on any path.
    #[default]
    Clean,
    /// Client-controlled on at least one path, clean on another.
    Maybe,
    /// Client-controlled on every path that reaches this point.
    Tainted,
}

impl Taint {
    /// The least upper bound of two interests.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Clean, Self::Clean) => Self::Clean,
            (Self::Tainted, _) | (_, Self::Tainted) => Self::Tainted,
            _ => Self::Maybe,
        }
    }

    /// Whether this value carries any client-controlled data.
    #[must_use]
    pub const fn is_tainted(self) -> bool {
        !matches!(self, Self::Clean)
    }
}

/// A taint level plus the tags of the value it describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TaintValue {
    pub level: Taint,
    pub tags: Tags,
}

impl TaintValue {
    /// A value with no taint.
    pub const CLEAN: Self = Self {
        level: Taint::Clean,
        tags: Tags::NONE,
    };

    /// A value that is definitely client-controlled.
    #[must_use]
    pub const fn tainted(tags: Tags) -> Self {
        Self {
            level: Taint::Tainted,
            tags,
        }
    }

    /// A value that is client-controlled on some path.
    #[must_use]
    pub const fn maybe(tags: Tags) -> Self {
        Self {
            level: Taint::Maybe,
            tags,
        }
    }

    /// A clean value that still carries ownership tags, such as an object the
    /// requesting player owns.
    #[must_use]
    pub const fn tagged(tags: Tags) -> Self {
        Self {
            level: Taint::Clean,
            tags,
        }
    }

    /// The least upper bound of two values.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        let level = self.level.join(other.level);
        let tags = self.tags.union(other.tags);

        Self { level, tags }
    }

    /// Whether this value carries any client-controlled data.
    #[must_use]
    pub const fn is_tainted(self) -> bool {
        self.level.is_tainted()
    }
}

#[cfg(test)]
mod tests {
    use super::{Taint, TaintValue};
    use crate::tags::Tags;

    #[test]
    fn taint_joins_towards_tainted() {
        assert_eq!(Taint::Clean.join(Taint::Clean), Taint::Clean);
        assert_eq!(Taint::Clean.join(Taint::Maybe), Taint::Maybe);
        assert_eq!(Taint::Maybe.join(Taint::Tainted), Taint::Tainted);
        assert_eq!(Taint::Tainted.join(Taint::Clean), Taint::Tainted);
    }

    #[test]
    fn tags_are_kept_across_a_join() {
        let number = TaintValue::tainted(Tags::NUMBER);
        let string = TaintValue::maybe(Tags::STRING);
        let joined = number.join(string);

        assert_eq!(joined.level, Taint::Tainted);
        assert!(joined.tags.contains(Tags::NUMBER));
        assert!(joined.tags.contains(Tags::STRING));
    }

    #[test]
    fn clean_values_are_not_tainted() {
        assert!(!TaintValue::CLEAN.is_tainted());
        assert!(TaintValue::maybe(Tags::NUMBER).is_tainted());
    }
}
