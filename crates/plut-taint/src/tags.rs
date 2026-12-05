//! The kinds of value a taint can describe.
//!
//! Tags make propagation useful: a number that comes from a client is not the same
//! problem as a string, an instance or a table. A tag is not a type; it is the
//! smallest fact the rules need to pick the right sink and the right sanitizer.

use std::ops::BitOr;

/// One or more value tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Tags(u16);

impl Tags {
    /// No tag. A clean value has no tags.
    pub const NONE: Self = Self(0);
    /// A number. Includes `NaN` and infinity as possible values.
    pub const NUMBER: Self = Self(1 << 0);
    /// A string, including invalid UTF-8 byte strings.
    pub const STRING: Self = Self(1 << 1);
    /// A Roblox `Instance` reference.
    pub const INSTANCE: Self = Self(1 << 2);
    /// A table. It may contain taint below its top level.
    pub const TABLE: Self = Self(1 << 3);
    /// A value the client owns or can change, such as a character property.
    pub const CLIENT_OWNED: Self = Self(1 << 4);
    /// A server-owned instance that the client selected by a key. The object is still
    /// server data; the client only chose which one.
    pub const CLIENT_SELECTED: Self = Self(1 << 5);
    /// A server-owned list of instances, such as the result of `GetChildren()`. The
    /// list itself is not client data; an index into it can be.
    pub const SERVER_CHILDREN: Self = Self(1 << 6);
    /// An instance or value that belongs to the requesting player: `player.Backpack`,
    /// `player.Character`, or `playerCars[player.UserId]`. A client key can still choose
    /// which of the player's own objects is used, but never another player's.
    pub const SELF_OWNED: Self = Self(1 << 7);
    /// `SELF_OWNED` holds on every path. This is the must-fact the lookup uses: a value
    /// that is self-owned on one branch and shared on another is not definitely self-owned.
    pub const SELF_OWNED_MUST: Self = Self(1 << 8);
    /// Definitely the player's own value: both the may and the must fact.
    pub const SELF: Self = Self::SELF_OWNED.union(Self::SELF_OWNED_MUST);

    /// Join two tag sets. Ownership is special: `SELF_OWNED` unions (it may be the
    /// player's on some path), but `SELF_OWNED_MUST` intersects (it must be the player's
    /// on every path).
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        let must = self.intersection(other).intersection(Self::SELF_OWNED_MUST);
        self.union(other).without(Self::SELF_OWNED_MUST).union(must)
    }

    /// The union of two tag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The intersection of two tag sets.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether every tag in `other` is present.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Remove one tag.
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for Tags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::Tags;

    #[test]
    fn union_keeps_every_tag() {
        let tags = Tags::NUMBER | Tags::STRING;
        assert!(tags.contains(Tags::NUMBER));
        assert!(tags.contains(Tags::STRING));
        assert!(!tags.contains(Tags::INSTANCE));
    }

    #[test]
    fn empty_is_the_identity() {
        let tags = Tags::INSTANCE | Tags::NONE;
        assert_eq!(tags, Tags::INSTANCE);
        assert!(Tags::NONE.is_empty());
    }

    #[test]
    fn must_ownership_intersects_on_join() {
        let mixed = Tags::SELF.join(Tags::NONE);
        assert!(mixed.contains(Tags::SELF_OWNED));
        assert!(!mixed.contains(Tags::SELF_OWNED_MUST));

        let both = Tags::SELF.join(Tags::SELF);
        assert!(both.contains(Tags::SELF_OWNED_MUST));
    }
}
