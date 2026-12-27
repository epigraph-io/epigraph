//! Why a claim is replaced: the `retired_cause` of a revision (migration 489).

/// Why a `supersede_claim` caller replaces a claim. Recorded only, as the
/// retired claim's `retired_cause` and the `supersedes` edge's
/// `properties.kind`: the act and its cascade do the same for every cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SupersedeCause {
    /// The old claim was wrong. What a caller who names no cause gets.
    #[default]
    Correction,
    /// The old claim was right when it was made; what it describes changed.
    Update,
    /// The same statement in other words.
    Restatement,
}

impl SupersedeCause {
    /// Every cause, in declaration order: the revision causes migration 489's
    /// `claims_retired_cause_by_kind` admits.
    pub const ALL: [Self; 3] = [Self::Correction, Self::Update, Self::Restatement];

    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Correction => "correction",
            Self::Update => "update",
            Self::Restatement => "restatement",
        }
    }

    /// A request's optional `cause`: absent is [`Self::Correction`], and any
    /// other text than the three is refused with a message that says so.
    ///
    /// # Errors
    /// The refusal's text.
    pub fn from_request(cause: Option<&str>) -> Result<Self, String> {
        let Some(given) = cause else {
            return Ok(Self::default());
        };
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == given)
            .ok_or_else(|| {
                "cause must be one of correction, update or restatement; nothing was written"
                    .to_string()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::SupersedeCause;

    #[test]
    fn a_request_names_one_of_the_three_or_none() {
        assert_eq!(
            SupersedeCause::from_request(None),
            Ok(SupersedeCause::Correction)
        );
        for c in SupersedeCause::ALL {
            assert_eq!(SupersedeCause::from_request(Some(c.as_str())), Ok(c));
        }
        for bad in ["", "Correction", "refuted", " update"] {
            let refused = SupersedeCause::from_request(Some(bad)).expect_err(bad);
            for c in SupersedeCause::ALL {
                assert!(refused.contains(c.as_str()), "{refused}");
            }
        }
    }
}
