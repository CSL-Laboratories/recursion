//! Exact dotted identifiers are capabilities. Prefixes carry no implicit rights.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::Arc;

pub const MAX_NAMES: usize = 64;
pub const MAX_NAME_CHARS: usize = 64;
const MAX_SEGMENTS: usize = 4;
const MAX_SEGMENT_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CapError {
    BadName,
    TooMany,
    Duplicate,
    UnknownGrant,
    Revoked,
    Exhausted,
}

impl CapError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadName => "bad_name",
            Self::TooMany => "too_many_names",
            Self::Duplicate => "duplicate_name",
            Self::UnknownGrant => "unknown_grant",
            Self::Revoked => "revoked",
            Self::Exhausted => "grant_exhausted",
        }
    }
}

pub fn is_reserved_name(name: &str) -> bool {
    matches!(
        name,
        "host" | "approved" | "air_gapped" | "confined" | "host_verified"
    ) || name.starts_with("host.")
}

fn valid_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    segment.len() <= MAX_SEGMENT_BYTES
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The canonical ASCII spelling is the id. Distinct names never alias via a hash.
#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct Cap(Arc<str>);

impl Cap {
    pub fn new(name: &str) -> Result<Self, CapError> {
        if name.len() > MAX_NAME_CHARS {
            return Err(CapError::BadName);
        }
        for (i, part) in name.split('.').enumerate() {
            if i >= MAX_SEGMENTS || !valid_segment(part) {
                return Err(CapError::BadName);
            }
        }
        Ok(Self(Arc::from(name)))
    }

    pub fn id(&self) -> &str {
        &self.0
    }

    pub fn is_reserved(&self) -> bool {
        is_reserved_name(self.id())
    }
}

impl std::borrow::Borrow<str> for Cap {
    fn borrow(&self) -> &str {
        self.id()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CapSet(BTreeSet<Cap>);

impl CapSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply the declaration limit at the boundary. A lattice join must never
    /// truncate its result, even when combining two disjoint declarations.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, CapError> {
        let mut result = Self::new();
        for name in names {
            if result.len() >= MAX_NAMES {
                return Err(CapError::TooMany);
            }
            if !result.insert(Cap::new(name)?) {
                return Err(CapError::Duplicate);
            }
        }
        Ok(result)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Cap> {
        self.0.iter()
    }

    pub fn insert(&mut self, cap: Cap) -> bool {
        self.0.insert(cap)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }

    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }

    #[must_use]
    pub fn meet(&self, other: &Self) -> Self {
        Self(self.0.intersection(&other.0).cloned().collect())
    }

    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0).cloned().collect())
    }

    #[must_use]
    pub fn derive(&self, requested: &Self) -> Self {
        self.meet(requested)
    }

    pub fn attenuate(&mut self, restriction: &Self) {
        self.0.retain(|cap| restriction.0.contains(cap));
    }
}

impl PartialOrd for CapSet {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        match (self.is_subset_of(other), other.is_subset_of(self)) {
            (true, true) => Some(Ordering::Equal),
            (true, false) => Some(Ordering::Less),
            (false, true) => Some(Ordering::Greater),
            (false, false) => None,
        }
    }
}

pub fn meet(left: &CapSet, right: &CapSet) -> CapSet {
    left.meet(right)
}

pub fn join(left: &CapSet, right: &CapSet) -> CapSet {
    left.join(right)
}

pub fn derive(current: &CapSet, restriction: &CapSet) -> CapSet {
    current.derive(restriction)
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum Principal {
    Host,
    Agent(u64),
    Plugin(u64),
}

impl Principal {
    pub const fn is_host(&self) -> bool {
        matches!(self, Self::Host)
    }
}

pub fn grantable(principal: &Principal, requested: &CapSet) -> CapSet {
    if principal.is_host() {
        return requested.clone();
    }
    CapSet(
        requested
            .iter()
            .filter(|cap| !cap.is_reserved())
            .cloned()
            .collect(),
    )
}

pub type GrantId = usize;

#[derive(Debug)]
pub struct GrantNode {
    pub principal: Principal,
    pub parent: Option<GrantId>,
    pub caps: CapSet,
    revoked: bool,
}

impl GrantNode {
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    fn permitted(&self) -> bool {
        self.principal.is_host() || !self.caps.iter().any(Cap::is_reserved)
    }
}

/// Append-only ids make parent edges strictly decreasing. Revocation can
/// therefore propagate in a single forward scan, without a recursion limit.
#[derive(Debug, Default)]
pub struct DelegationTree {
    nodes: Vec<GrantNode>,
}

impl DelegationTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn node(&self, id: GrantId) -> Option<&GrantNode> {
        self.nodes.get(id)
    }

    pub fn is_valid(&self, id: GrantId) -> bool {
        self.node(id).is_some_and(|node| !node.revoked)
    }

    pub fn permits(&self, id: GrantId, principal: &Principal, name: &str) -> bool {
        self.node(id).is_some_and(|node| {
            !node.revoked && node.principal == *principal && node.caps.contains(name)
        })
    }

    pub fn grantable(principal: &Principal, requested: &CapSet) -> CapSet {
        grantable(principal, requested)
    }

    fn append(
        &mut self,
        parent: Option<GrantId>,
        principal: Principal,
        caps: CapSet,
    ) -> Result<GrantId, CapError> {
        let id = self.nodes.len();
        self.nodes.try_reserve(1).map_err(|_| CapError::Exhausted)?;
        self.nodes.push(GrantNode {
            parent,
            principal,
            caps,
            revoked: false,
        });
        Ok(id)
    }

    /// Authority to create roots belongs to the owner of the tree.
    pub fn grant_root(
        &mut self,
        principal: Principal,
        requested: &CapSet,
    ) -> Result<GrantId, CapError> {
        self.append(None, principal, grantable(&principal, requested))
    }

    pub fn delegate(
        &mut self,
        parent: GrantId,
        principal: Principal,
        requested: &CapSet,
    ) -> Result<GrantId, CapError> {
        let source = self.node(parent).ok_or(CapError::UnknownGrant)?;
        if source.revoked {
            return Err(CapError::Revoked);
        }
        let mut caps = derive(&source.caps, requested);
        if !principal.is_host() {
            caps.0.retain(|cap| !cap.is_reserved());
        }
        self.append(Some(parent), principal, caps)
    }

    pub fn revoke(&mut self, root: GrantId) -> Result<usize, CapError> {
        let node = self.nodes.get_mut(root).ok_or(CapError::UnknownGrant)?;
        if node.revoked {
            return Ok(0);
        }
        node.revoked = true;
        let mut count = 1;
        for id in root + 1..self.nodes.len() {
            if self.nodes[id].revoked {
                continue;
            }
            if let Some(parent) = self.nodes[id].parent {
                if self.nodes[parent].revoked {
                    self.nodes[id].revoked = true;
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    pub fn invariant(&self) -> bool {
        self.nodes.iter().enumerate().all(|(id, child)| {
            if !child.permitted() {
                return false;
            }
            match child.parent {
                None => true,
                Some(parent) if parent < id => {
                    let source = &self.nodes[parent];
                    (!source.revoked || child.revoked) && child.caps.is_subset_of(&source.caps)
                }
                Some(_) => false,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_and_grammar() -> Result<(), CapError> {
        for name in [
            "host",
            "host.x",
            "approved",
            "confined",
            "air_gapped",
            "host_verified",
        ] {
            assert!(Cap::new(name)?.is_reserved());
        }
        for name in [
            "",
            "Host",
            "x.",
            "host..a",
            "a.b.c.d.e",
            "a.1",
            "a-b",
            "\u{100}",
        ] {
            assert!(Cap::new(name).is_err());
        }
        assert!(!Cap::new("hosted.read")?.is_reserved());
        assert_eq!(CapSet::from_names(["x", "x"]), Err(CapError::Duplicate));
        Ok(())
    }

    #[test]
    fn order_and_revocation() -> Result<(), CapError> {
        let a = CapSet::from_names(["host", "log.write"])?;
        let b = CapSet::from_names(["log.write", "clock.read"])?;
        assert_eq!(a.partial_cmp(&b), None);
        assert!(derive(&a, &b) <= a);
        assert_eq!(meet(&join(&a, &b), &a), a);
        let mut tree = DelegationTree::new();
        let root = tree.grant_root(Principal::Host, &a)?;
        let child = tree.delegate(root, Principal::Agent(1), &join(&a, &b))?;
        let sibling = tree.delegate(root, Principal::Plugin(1), &b)?;
        let leaf = tree.delegate(child, Principal::Host, &a)?;
        assert!(!tree.permits(leaf, &Principal::Host, "host"));
        assert!(!tree.permits(child, &Principal::Agent(1), "clock.read"));
        assert_eq!(tree.revoke(child)?, 2);
        assert!(!tree.is_valid(leaf));
        assert!(tree.permits(sibling, &Principal::Plugin(1), "log.write"));
        assert_eq!(
            tree.delegate(leaf, Principal::Host, &a),
            Err(CapError::Revoked)
        );
        assert!(tree.invariant());
        Ok(())
    }
}
