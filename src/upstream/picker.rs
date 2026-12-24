//! Upstream selection strategies: weighted random load balancing and
//! failover (round-robin with fallback ordering).

use tracing::trace;

/// How the manager chooses among healthy upstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SelectionStrategy {
    /// Pick randomly, proportional to each upstream's `weight`.
    #[default]
    Weighted,
    /// Try upstreams in round-robin order, falling back through the list.
    Failover,
}

impl SelectionStrategy {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "weighted" | "weight" | "random" => Some(SelectionStrategy::Weighted),
            "failover" | "round-robin" | "roundrobin" | "fallback" | "rr" => {
                Some(SelectionStrategy::Failover)
            }
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SelectionStrategy::Weighted => "weighted",
            SelectionStrategy::Failover => "failover",
        }
    }
}

/// Minimal view of an upstream the picker needs.
#[derive(Debug, Clone, Copy)]
pub struct Candidate {
    /// Index into the manager's upstream list.
    pub index: usize,
    /// Configured load-balancing weight (0 treated as 1).
    pub weight: u32,
    /// Whether the circuit breaker currently allows queries.
    pub healthy: bool,
}

/// Selects upstreams according to a [`SelectionStrategy`].
#[derive(Debug, Clone)]
pub struct Picker {
    strategy: SelectionStrategy,
    /// Rotation offset for the failover strategy.
    cursor: usize,
    /// Small xorshift RNG for weighted selection (no external rand dep).
    rng_state: u64,
}

impl Picker {
    pub fn new(strategy: SelectionStrategy) -> Self {
        // Seed from the clock so runs differ; xorshift only needs nonzero.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x2545_F491_4F6C_DD1D)
            | 1;
        Self {
            strategy,
            cursor: 0,
            rng_state: seed,
        }
    }

    pub fn strategy(&self) -> SelectionStrategy {
        self.strategy
    }

    /// Return the indices of healthy upstreams in selection order.
    ///
    /// - `Weighted`: random order with probability proportional to weight.
    /// - `Failover`: configured order rotated by an internal cursor
    ///   (round-robin), so load spreads across queries while preserving
    ///   fallback ordering.
    pub fn select(&mut self, candidates: &[Candidate]) -> Vec<usize> {
        let healthy: Vec<Candidate> = candidates.iter().filter(|c| c.healthy).copied().collect();
        if healthy.is_empty() {
            return Vec::new();
        }

        match self.strategy {
            SelectionStrategy::Weighted => self.weighted_order(&healthy),
            SelectionStrategy::Failover => {
                let n = healthy.len();
                let start = self.cursor % n;
                self.cursor = self.cursor.wrapping_add(1);
                (0..n).map(|i| healthy[(start + i) % n].index).collect()
            }
        }
    }

    /// Weighted random ordering without replacement: repeatedly pick from
    /// the remaining pool with probability weight / total_weight.
    fn weighted_order(&mut self, pool: &[Candidate]) -> Vec<usize> {
        let mut remaining: Vec<Candidate> = pool.to_vec();
        let mut order = Vec::with_capacity(pool.len());
        while !remaining.is_empty() {
            let total: u64 = remaining.iter().map(|c| u64::from(c.weight.max(1))).sum();
            let ticket = self.next_u64() % total;
            let mut acc = 0u64;
            let mut chosen = remaining.len() - 1;
            for (i, c) in remaining.iter().enumerate() {
                acc += u64::from(c.weight.max(1));
                if ticket < acc {
                    chosen = i;
                    break;
                }
            }
            order.push(remaining.remove(chosen).index);
        }
        trace!(order = ?order, "weighted upstream selection");
        order
    }

    fn next_u64(&mut self) -> u64 {
        // xorshift64
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(weights: &[u32], healthy: &[bool]) -> Vec<Candidate> {
        weights
            .iter()
            .zip(healthy)
            .enumerate()
            .map(|(index, (&weight, &healthy))| Candidate {
                index,
                weight,
                healthy,
            })
            .collect()
    }

    #[test]
    fn failover_rotates_and_falls_back() {
        let mut p = Picker::new(SelectionStrategy::Failover);
        let cands = candidates(&[1, 1, 1], &[true, true, true]);
        let first = p.select(&cands);
        let second = p.select(&cands);
        assert_eq!(first, vec![0, 1, 2]);
        assert_eq!(second, vec![1, 2, 0], "cursor rotates the first choice");
        let mut first_sorted = first.clone();
        first_sorted.sort();
        let mut second_sorted = second.clone();
        second_sorted.sort();
        assert_eq!(first_sorted, second_sorted, "same fallback set");
    }

    #[test]
    fn failover_skips_unhealthy() {
        let mut p = Picker::new(SelectionStrategy::Failover);
        let cands = candidates(&[1, 1, 1], &[false, true, true]);
        assert_eq!(p.select(&cands), vec![1, 2]);
    }

    #[test]
    fn all_unhealthy_selects_nothing() {
        let mut p = Picker::new(SelectionStrategy::Weighted);
        let cands = candidates(&[1, 1], &[false, false]);
        assert!(p.select(&cands).is_empty());
    }

    #[test]
    fn weighted_respects_distribution() {
        let mut p = Picker::new(SelectionStrategy::Weighted);
        // weight 9 vs 1: first pick should be index 0 the vast majority.
        let cands = candidates(&[9, 1], &[true, true]);
        let mut first_zero = 0;
        let trials = 500;
        for _ in 0..trials {
            let order = p.select(&cands);
            assert_eq!(order.len(), 2);
            if order[0] == 0 {
                first_zero += 1;
            }
        }
        assert!(
            first_zero > trials * 3 / 4,
            "expected index 0 first ~90% of the time, got {first_zero}/{trials}"
        );
    }

    #[test]
    fn weighted_covers_all_upstreams() {
        let mut p = Picker::new(SelectionStrategy::Weighted);
        let cands = candidates(&[2, 3, 5], &[true, true, true]);
        let order = p.select(&cands);
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(sorted, vec![0, 1, 2]);
    }

    #[test]
    fn strategy_parse() {
        assert_eq!(
            SelectionStrategy::parse("weighted"),
            Some(SelectionStrategy::Weighted)
        );
        assert_eq!(
            SelectionStrategy::parse("FAILOVER"),
            Some(SelectionStrategy::Failover)
        );
        assert_eq!(
            SelectionStrategy::parse("round-robin"),
            Some(SelectionStrategy::Failover)
        );
        assert_eq!(SelectionStrategy::parse("nonsense"), None);
    }
}
