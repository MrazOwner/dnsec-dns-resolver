//! Intrusive doubly-linked-list LRU with O(1) get/move/insert/evict.
//!
//! Nodes live in an arena (`Vec<Node>`); the map from cache key to arena
//! slot is owned by the shard, so this structure only manages ordering.

/// Sentinel node id meaning "no node".
pub type NodeId = u32;
pub const NO_NODE: NodeId = u32::MAX;

#[derive(Debug, Clone)]
pub struct Node {
    pub prev: NodeId,
    pub next: NodeId,
}

/// Ordered LRU container. `head` is the most-recently-used end.
#[derive(Debug)]
pub struct Lru {
    nodes: Vec<Node>,
    head: NodeId,
    tail: NodeId,
    len: usize,
}

impl Lru {
    pub fn new() -> Self {
        Lru {
            nodes: Vec::new(),
            head: NO_NODE,
            tail: NO_NODE,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Push a fresh node at the front; returns its id.
    pub fn push_front(&mut self) -> NodeId {
        let id = self.nodes.len() as NodeId;
        self.nodes.push(Node {
            prev: NO_NODE,
            next: self.head,
        });
        if self.head != NO_NODE {
            self.nodes[self.head as usize].prev = id;
        } else {
            self.tail = id;
        }
        self.head = id;
        self.len += 1;
        id
    }

    /// Move an existing node to the front (most recently used).
    pub fn touch(&mut self, id: NodeId) {
        if id == NO_NODE || id as usize >= self.nodes.len() {
            return;
        }
        if self.head == id {
            return;
        }
        let prev = self.nodes[id as usize].prev;
        let next = self.nodes[id as usize].next;
        if prev != NO_NODE {
            self.nodes[prev as usize].next = next;
        }
        if next != NO_NODE {
            self.nodes[next as usize].prev = prev;
        }
        if self.tail == id {
            self.tail = prev;
        }
        self.nodes[id as usize].prev = NO_NODE;
        self.nodes[id as usize].next = self.head;
        if self.head != NO_NODE {
            self.nodes[self.head as usize].prev = id;
        }
        self.head = id;
    }

    /// Remove a node from the list.
    pub fn remove(&mut self, id: NodeId) {
        if id == NO_NODE || id as usize >= self.nodes.len() {
            return;
        }
        let prev = self.nodes[id as usize].prev;
        let next = self.nodes[id as usize].next;
        if prev != NO_NODE {
            self.nodes[prev as usize].next = next;
        } else {
            self.head = next;
        }
        if next != NO_NODE {
            self.nodes[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
        self.nodes[id as usize].prev = NO_NODE;
        self.nodes[id as usize].next = NO_NODE;
        self.len -= 1;
    }

    /// Pop the least-recently-used node (tail). Returns its id or `NO_NODE`.
    pub fn pop_lru(&mut self) -> NodeId {
        let id = self.tail;
        if id != NO_NODE {
            self.remove(id);
        }
        id
    }

    /// Remove all nodes, resetting the arena.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.head = NO_NODE;
        self.tail = NO_NODE;
        self.len = 0;
    }
}

impl Default for Lru {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evict_order() {
        let mut lru = Lru::new();
        let a = lru.push_front();
        let b = lru.push_front();
        let c = lru.push_front();
        lru.touch(a); // order MRU -> LRU: a, c, b
        assert_eq!(lru.pop_lru(), b);
        assert_eq!(lru.pop_lru(), c);
        assert_eq!(lru.pop_lru(), a);
        assert_eq!(lru.pop_lru(), NO_NODE);
    }

    #[test]
    fn touch_mru_is_noop() {
        let mut lru = Lru::new();
        let a = lru.push_front();
        let b = lru.push_front();
        lru.touch(a);
        assert_eq!(lru.head, a);
        assert_eq!(lru.pop_lru(), b);
        assert_eq!(lru.pop_lru(), a);
    }
}
