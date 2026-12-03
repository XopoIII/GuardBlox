//! The maintainability index, using Radon's normalized formula.

/// Radon's maintainability rank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MiRank {
    A,
    B,
    C,
}

impl MiRank {
    /// The rank of an MI score: A above 19, B above 9, C otherwise.
    #[must_use]
    pub fn of(score: f64) -> Self {
        if score > 19.0 {
            Self::A
        } else if score > 9.0 {
            Self::B
        } else {
            Self::C
        }
    }

    /// The single-letter name used in the report.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
        }
    }

    /// Whether this rank is worse than `floor`.
    #[must_use]
    pub fn is_worse_than(self, floor: Self) -> bool {
        self > floor
    }
}

/// Compute the MI and its rank.
#[must_use]
pub(crate) fn compute(
    volume: f64,
    complexity: usize,
    lloc: usize,
    comments: usize,
    sloc: usize,
) -> (f64, MiRank) {
    if volume <= 0.0 || lloc == 0 {
        return (100.0, MiRank::A);
    }

    let comment_percent = if sloc == 0 {
        0.0
    } else {
        comments as f64 / sloc as f64 * 100.0
    };
    let comment_scale = (2.46 * comment_percent.to_radians()).sqrt();

    let raw = 171.0 - 5.2 * volume.ln() - 0.23 * complexity as f64 - 16.2 * (lloc as f64).ln()
        + 50.0 * comment_scale.sin();
    let score = (raw * 100.0 / 171.0).clamp(0.0, 100.0);

    (score, MiRank::of(score))
}

#[cfg(test)]
mod tests {
    use super::{MiRank, compute};

    #[test]
    fn ranks_follow_radon_thresholds() {
        assert_eq!(MiRank::of(20.0), MiRank::A);
        assert_eq!(MiRank::of(19.0), MiRank::B);
        assert_eq!(MiRank::of(9.1), MiRank::B);
        assert_eq!(MiRank::of(9.0), MiRank::C);
    }

    #[test]
    fn more_complexity_lowers_the_score() {
        let (simple, _) = compute(100.0, 5, 50, 5, 50);
        let (complex, _) = compute(100.0, 50, 50, 5, 50);
        assert!(simple > complex);
    }

    #[test]
    fn a_file_without_volume_is_perfectly_maintainable() {
        assert_eq!(compute(0.0, 5, 0, 0, 0).0, 100.0);
    }
}
