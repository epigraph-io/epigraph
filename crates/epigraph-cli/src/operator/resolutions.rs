//! Resolution claims (migration 471) in the operator verbs that move claims.
//!
//! A resolution lives where the claims it settles live
//! (`epigraph_resolution_tenancy`), and a trigger moves it when they move. A
//! batch may not let the trigger do that on its own: the resolution is a claim
//! with evidence and a trace, which the batch would move without recording
//! them, so its census would fail and nothing could put them back.
//!
//! So the verbs move a resolution the way they move any claim. The plan adds
//! every resolution that follows a listed claim, and every resolution about
//! one of those ([`Links::settle`]); it is recorded, counted, moved in the same
//! statement as its claims, and restored from the same manifest. The trigger
//! then finds nothing left to do.
//!
//! What cannot be moved like that is HELD, with the claims it names, before
//! anything is written:
//!
//! * the claims of a conflict would end private in two groups, so its
//!   resolution would go to its author's own group;
//! * the resolution would go somewhere else than the verb's target;
//! * the verb's own rules hold the resolution (a private row, a seal);
//! * a listed resolution whose claims stay behind;
//! * on a reversal, a resolution written since the run, which would follow.
//!
//! Claims that share a resolution go in one batch ([`Links::batches`]). Every
//! batch asks again under its locks ([`held`]). On a database before 471 there
//! are no resolutions and none of this does anything.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context;
use sqlx::PgConnection;
use uuid::Uuid;

/// `(owner_group_id, visibility)`.
pub type Pair = (Uuid, String);

/// One resolution and where it is.
#[derive(Clone, Debug)]
struct Resolution {
    /// The claims it names (`claim_lo`, `claim_hi`).
    named: Vec<Uuid>,
    settled: Uuid,
    /// Its words are about the settled claim alone.
    own_home: bool,
    /// Public until one of its claims narrowed: public again with them.
    narrowed: bool,
}

/// Where a resolution must be, given where its claims are.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Home {
    At(Pair),
    /// Its claims are private in different groups.
    Split,
}

/// Every resolution that names some claims, or names such a resolution.
#[derive(Clone, Debug, Default)]
pub struct Links {
    resolutions: BTreeMap<Uuid, Resolution>,
    /// Where each resolution and each claim one names is now.
    now: BTreeMap<Uuid, Pair>,
}

/// What a move of some claims means for their resolutions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// The resolutions that move with the claims, and were not listed.
    pub added: Vec<Uuid>,
    /// The listed claims that may not move, and why.
    pub held: BTreeMap<Uuid, String>,
}

/// A row of the closure read.
type Row = (Uuid, Uuid, Option<Uuid>, Uuid, bool, bool);

impl Links {
    /// The resolutions among and about `ids`, transitively.
    ///
    /// # Errors
    /// A query fails.
    pub async fn load(conn: &mut PgConnection, ids: &[Uuid]) -> anyhow::Result<Self> {
        if ids.is_empty()
            || !super::tables::has_column(conn, "claim_resolutions", "owner_group_id").await?
        {
            return Ok(Self::default());
        }
        let rows: Vec<Row> = sqlx::query_as(
            "WITH RECURSIVE of(id) AS ( \
                 SELECT unnest($1::uuid[]) \
                 UNION \
                 SELECT r.resolution_claim_id FROM claim_resolutions r \
                   JOIN of ON r.claim_lo = of.id OR r.claim_hi = of.id) \
             SELECT r.resolution_claim_id, r.claim_lo, r.claim_hi, r.settled_claim_id, \
                    r.own_home, r.narrowed \
               FROM claim_resolutions r JOIN of ON of.id = r.resolution_claim_id",
        )
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
        .context("reading the resolutions of the listed claims")?;
        let resolutions: BTreeMap<Uuid, Resolution> = rows
            .into_iter()
            .map(|(id, lo, hi, settled, own_home, narrowed)| {
                (
                    id,
                    Resolution {
                        named: std::iter::once(lo).chain(hi).collect(),
                        settled,
                        own_home,
                        narrowed,
                    },
                )
            })
            .collect();
        let claims: Vec<Uuid> = resolutions
            .iter()
            .flat_map(|(id, r)| std::iter::once(*id).chain(r.named.iter().copied()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let now: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT id, owner_group_id, visibility::text FROM claims WHERE id = ANY($1)",
        )
        .bind(&claims)
        .fetch_all(&mut *conn)
        .await
        .context("reading where the resolutions and their claims are")?;
        Ok(Self {
            resolutions,
            now: now.into_iter().map(|(id, g, v)| (id, (g, v))).collect(),
        })
    }

    /// `epigraph_resolution_tenancy`, with the claims in `moved` already where
    /// they go.
    fn home(&self, r: &Resolution, moved: &BTreeMap<Uuid, Pair>) -> Option<Home> {
        let at = |id: &Uuid| moved.get(id).or_else(|| self.now.get(id));
        let mut private: BTreeSet<Uuid> = BTreeSet::new();
        for id in &r.named {
            if r.own_home && *id != r.settled {
                continue;
            }
            let (owner, visibility) = at(id)?;
            if visibility != "public" {
                private.insert(*owner);
            }
        }
        let mut groups = private.into_iter();
        Some(match (groups.next(), groups.next()) {
            (None, _) => Home::At((at(&r.settled)?.0, "public".into())),
            (Some(g), None) => Home::At((g, "group".into())),
            (Some(_), Some(_)) => Home::Split,
        })
    }

    /// Where the follow trigger would put `id`, a resolution that is not
    /// itself moved, once the claims in `moved` are; `None`: it stays.
    fn follows(&self, id: Uuid, r: &Resolution, moved: &BTreeMap<Uuid, Pair>) -> Option<Home> {
        if !r.named.iter().any(|c| moved.contains_key(c)) {
            return None;
        }
        let now = self.now.get(&id)?;
        let home = self.home(r, moved)?;
        if let Home::At(at) = &home {
            let kept_private = at.1 == "public" && now.1 != "public" && !r.narrowed;
            if kept_private || at == now {
                return None;
            }
        }
        Some(home)
    }

    /// The width guard's answer to `id` ending at `to`, or why not.
    fn may_end(&self, r: &Resolution, to: &Pair, moved: &BTreeMap<Uuid, Pair>) -> bool {
        match self.home(r, moved) {
            Some(Home::At(at)) if at.1 != "public" || to.1 == "public" => {
                at == *to && !(r.own_home && to.1 == "public")
            }
            Some(Home::At(_)) => true,
            Some(Home::Split) | None => false,
        }
    }

    /// What moving each claim of `moving` to its pair means. With `follow`,
    /// a resolution whose place becomes that pair is added, unless `refused`
    /// names it (with the reason the verb itself will not move it). Without,
    /// a resolution that would follow and is not listed holds its claims.
    ///
    /// Holding a claim can change where another one's resolution goes, so this
    /// repeats until nothing more is held.
    #[must_use]
    pub fn settle(
        &self,
        moving: &BTreeMap<Uuid, Pair>,
        refused: &BTreeMap<Uuid, String>,
        follow: Option<&Pair>,
    ) -> Settled {
        let mut refused = refused.clone();
        let mut held: BTreeMap<Uuid, String> = BTreeMap::new();
        loop {
            let mut moved = moving.clone();
            moved.retain(|id, _| !held.contains_key(id));
            let mut added = Vec::new();
            if let Some(target) = follow {
                loop {
                    let next: Vec<Uuid> = self
                        .resolutions
                        .iter()
                        .filter(|(id, r)| {
                            !moved.contains_key(id)
                                && !held.contains_key(id)
                                && !refused.contains_key(id)
                                && self.follows(**id, r, &moved) == Some(Home::At(target.clone()))
                        })
                        .map(|(id, _)| *id)
                        .collect();
                    if next.is_empty() {
                        break;
                    }
                    for id in next {
                        moved.insert(id, target.clone());
                        added.push(id);
                    }
                }
            }
            let mut stop: Vec<(Uuid, String)> = Vec::new();
            for (id, r) in &self.resolutions {
                if let Some(to) = moved.get(id) {
                    if !self.may_end(r, to, &moved) {
                        stop.push((
                            *id,
                            "it is a resolution and moves only with the claims it settles, which \
                             would not be where it goes"
                                .into(),
                        ));
                    }
                    continue;
                }
                let Some(home) = self.follows(*id, r, &moved) else {
                    continue;
                };
                let why = match (refused.get(id).or_else(|| held.get(id)), home) {
                    (Some(why), _) => {
                        format!("its resolution {id} would follow and cannot move: {why}")
                    }
                    (None, Home::Split) => format!(
                        "its resolution {id} names another claim that would be private in a \
                         different group; move both claims to the same place"
                    ),
                    (None, Home::At((owner, visibility))) => format!(
                        "its resolution {id} would follow to ({owner}, {visibility}), which this \
                         act does not record (it settles a claim that stays, or was written \
                         since the plan or the run)"
                    ),
                };
                stop.extend(
                    r.named
                        .iter()
                        .filter(|c| moved.contains_key(c))
                        .map(|c| (*c, why.clone())),
                );
            }
            if stop.is_empty() {
                return Settled { added, held };
            }
            for (id, why) in stop {
                if moving.contains_key(&id) {
                    held.entry(id).or_insert(why);
                } else {
                    refused.entry(id).or_insert(why);
                }
            }
        }
    }

    /// `items` in batches of about `size`, in order, with the claims that
    /// share a resolution, and that resolution, in one batch (which may then
    /// be larger than `size`).
    #[must_use]
    pub fn batches<T: Clone>(
        &self,
        items: &[T],
        id_of: impl Fn(&T) -> Uuid,
        size: usize,
    ) -> Vec<Vec<T>> {
        let place: BTreeMap<Uuid, usize> = items
            .iter()
            .enumerate()
            .map(|(i, t)| (id_of(t), i))
            .collect();
        let mut family: Vec<usize> = (0..items.len()).collect();
        fn root(family: &mut [usize], mut i: usize) -> usize {
            while family[i] != i {
                family[i] = family[family[i]];
                i = family[i];
            }
            i
        }
        for (id, r) in &self.resolutions {
            let mut first = None;
            for i in std::iter::once(id)
                .chain(&r.named)
                .filter_map(|c| place.get(c).copied())
            {
                let here = root(&mut family, i);
                let to = *first.get_or_insert(here);
                let to = root(&mut family, to);
                let (lo, hi) = (to.min(here), to.max(here));
                family[hi] = lo;
                first = Some(lo);
            }
        }
        let mut members: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for i in 0..items.len() {
            let f = root(&mut family, i);
            members.entry(f).or_default().push(i);
        }
        let mut out: Vec<Vec<T>> = Vec::new();
        for m in members.into_values() {
            let fits = out.last().is_some_and(|b| b.len() + m.len() <= size.max(1));
            if !fits {
                out.push(Vec::new());
            }
            if let Some(b) = out.last_mut() {
                b.extend(m.into_iter().map(|i| items[i].clone()));
            }
        }
        out
    }
}

/// The claims of `moving` a batch must hold, asked under its locks: every
/// resolution that follows one of them has to be in `moving` too.
///
/// # Errors
/// A query fails.
pub async fn held(
    conn: &mut PgConnection,
    moving: &BTreeMap<Uuid, Pair>,
) -> anyhow::Result<BTreeMap<Uuid, String>> {
    let ids: Vec<Uuid> = moving.keys().copied().collect();
    let links = Links::load(conn, &ids).await?;
    Ok(links.settle(moving, &BTreeMap::new(), None).held)
}

/// `ids`, all going to `to`.
#[must_use]
pub fn all_to(ids: impl IntoIterator<Item = Uuid>, to: &Pair) -> BTreeMap<Uuid, Pair> {
    ids.into_iter().map(|id| (id, to.clone())).collect()
}

/// The plan's line about the resolutions it added; empty when it added none.
#[must_use]
pub fn plan_line(added: usize) -> String {
    if added == 0 {
        String::new()
    } else {
        format!(
            "RESOLUTIONS\t{added}\t(claims that settle a listed claim, or such a resolution; they \
             follow it and are counted as eligible)\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn public(g: u128) -> Pair {
        (u(g), "public".into())
    }

    fn group(g: u128) -> Pair {
        (u(g), "group".into())
    }

    fn links(claims: &[(u128, Pair)], resolutions: &[(u128, &[u128], u128)]) -> Links {
        Links {
            resolutions: resolutions
                .iter()
                .map(|(id, named, settled)| {
                    (
                        u(*id),
                        Resolution {
                            named: named.iter().map(|n| u(*n)).collect(),
                            settled: u(*settled),
                            own_home: false,
                            narrowed: false,
                        },
                    )
                })
                .collect(),
            now: claims.iter().map(|(id, p)| (u(*id), p.clone())).collect(),
        }
    }

    fn go(l: &Links, ids: &[u128], to: &Pair, refused: &[u128]) -> (Vec<Uuid>, Vec<Uuid>) {
        let s = l.settle(
            &all_to(ids.iter().map(|n| u(*n)), to),
            &refused.iter().map(|n| (u(*n), "no".into())).collect(),
            Some(to),
        );
        (s.added, s.held.into_keys().collect())
    }

    #[test]
    fn a_resolution_of_a_resolution_comes_along() {
        let l = links(
            &[(1, public(9)), (10, public(9)), (11, public(9))],
            &[(10, &[1], 1), (11, &[10], 10)],
        );
        assert_eq!(go(&l, &[1], &group(7), &[]), (vec![u(10), u(11)], vec![]));
        // One the verb will not move holds everything it hangs off.
        assert_eq!(go(&l, &[1], &group(7), &[11]), (vec![], vec![u(1)]));
        // Not listed, and nobody may add it.
        let s = l.settle(&all_to([u(1)], &group(7)), &BTreeMap::new(), None);
        assert_eq!(s.held.into_keys().collect::<Vec<_>>(), [u(1)]);
    }

    #[test]
    fn a_conflict_is_not_split_between_two_groups() {
        let l = links(
            &[(1, group(5)), (2, group(5)), (10, group(5))],
            &[(10, &[1, 2], 1)],
        );
        assert_eq!(go(&l, &[1], &group(7), &[]), (vec![], vec![u(1)]));
        assert_eq!(go(&l, &[1, 2], &group(7), &[]), (vec![u(10)], vec![]));
        // A public partner stays; the resolution goes with the private side.
        let l = links(
            &[(1, public(5)), (2, public(6)), (10, public(5))],
            &[(10, &[1, 2], 1)],
        );
        assert_eq!(go(&l, &[2], &group(7), &[]), (vec![u(10)], vec![]));
    }

    #[test]
    fn a_public_resolution_goes_to_the_settled_claims_owner_only() {
        let l = links(
            &[(1, public(5)), (2, public(5)), (10, public(5))],
            &[(10, &[1, 2], 1)],
        );
        assert_eq!(go(&l, &[1], &public(7), &[]), (vec![u(10)], vec![]));
        assert_eq!(go(&l, &[2], &public(7), &[]), (vec![], vec![]));
        // On its own it goes nowhere public.
        assert_eq!(go(&l, &[10], &public(7), &[]), (vec![], vec![u(10)]));
    }

    #[test]
    fn a_resolution_kept_private_stays_when_its_claim_is_public_again() {
        let mut l = links(&[(1, group(7)), (10, group(7))], &[(10, &[1], 1)]);
        let back = all_to([u(1)], &public(5));
        let none = BTreeMap::new();
        assert_eq!(l.settle(&back, &none, None), Settled::default());
        l.resolutions.get_mut(&u(10)).expect("it").narrowed = true;
        assert_eq!(
            l.settle(&back, &none, None).held.into_keys().next(),
            Some(u(1)),
            "the trigger would make it public"
        );
    }

    #[test]
    fn what_shares_a_resolution_shares_a_batch() {
        let l = links(&[], &[(10, &[1, 4], 1)]);
        let ids: Vec<Uuid> = [1, 2, 3, 4, 10, 5].map(u).to_vec();
        assert_eq!(
            l.batches(&ids, |id| *id, 2),
            [vec![u(1), u(4), u(10)], vec![u(2), u(3)], vec![u(5)]]
        );
        let plain = Links::default().batches(&ids, |id| *id, 4);
        assert_eq!(plain, [ids[..4].to_vec(), ids[4..].to_vec()]);
    }
}
