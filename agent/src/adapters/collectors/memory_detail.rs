//! Memory breakdown, swap and paging (VEZHA-208 S1b): what `/proc/meminfo` and `/proc/vmstat` say
//! beyond the used / total / free of the `memory` collector of S1 (which is kept as it was): the
//! available memory, the kernel's buffers, page cache, slab, dirty and shared memory, the huge pages,
//! swap in use, the swap traffic and the page-fault rates.

use std::sync::Arc;

use super::rate::{growth, per_second, percent, Points, Previous};
use super::spec::fast;
use crate::ports::clock::Clock;
use crate::ports::collector::{CollectCtx, Collector, CollectorSpec, Samples};
use crate::ports::platform::{PlatformProbe, VmCounters};
use crate::wire::CollectionFeature;

const MIB: f64 = 1024.0 * 1024.0;

pub struct MemoryDetailCollector {
    probe: Arc<dyn PlatformProbe>,
    clock: Arc<dyn Clock>,
    previous: Previous<VmCounters>,
}

impl MemoryDetailCollector {
    pub fn new(probe: Arc<dyn PlatformProbe>, clock: Arc<dyn Clock>) -> Self {
        Self {
            probe,
            clock,
            previous: Previous::new(),
        }
    }
}

impl Collector for MemoryDetailCollector {
    fn describe(&self) -> CollectorSpec {
        fast("memory_detail", CollectionFeature::Memory, 64)
    }

    fn collect(&self, _ctx: &CollectCtx) -> Samples {
        let mut out = Points::new();

        if let Some(m) = self.probe.memory_detail() {
            let mib = |bytes: u64| bytes as f64 / MIB;
            let gauge = |out: &mut Points, key: &str, value: Option<u64>| {
                if let Some(bytes) = value {
                    out.gauge(key, mib(bytes));
                }
            };
            if let Some(available) = m.mem_available {
                out.gauge("mem.available_mib", mib(available));
                if let Some(total) = m.mem_total {
                    out.gauge("mem.available_pct", percent(available as f64, total as f64));
                }
            }
            gauge(&mut out, "mem.buffers_mib", m.buffers);
            gauge(&mut out, "mem.cached_mib", m.cached);
            gauge(&mut out, "mem.slab_mib", m.slab);
            gauge(&mut out, "mem.slab_reclaimable_mib", m.sreclaimable);
            gauge(&mut out, "mem.slab_unreclaimable_mib", m.sunreclaimable);
            gauge(&mut out, "mem.dirty_mib", m.dirty);
            gauge(&mut out, "mem.writeback_mib", m.writeback);
            gauge(&mut out, "mem.shmem_mib", m.shmem);
            gauge(&mut out, "mem.mapped_mib", m.mapped);
            gauge(&mut out, "mem.anon_mib", m.anon_pages);
            gauge(&mut out, "mem.committed_mib", m.committed_as);
            // huge pages, only on a host that has any reserved (the others have a row of zeros)
            if let Some(total) = m.hugepages_total.filter(|t| *t > 0) {
                out.gauge("mem.hugepages_total", total as f64);
                if let Some(free) = m.hugepages_free {
                    out.gauge("mem.hugepages_free", free as f64);
                }
                if let Some(size) = m.hugepage_size {
                    out.gauge("mem.hugepages_total_mib", mib(total.saturating_mul(size)));
                }
            }
            if let Some(total) = m.swap_total {
                // a free count above the total is a kernel that is mid-update: no negative swap
                let free = m.swap_free.unwrap_or(total).min(total);
                let used = total - free;
                out.gauge("swap.total_mib", mib(total));
                out.gauge("swap.free_mib", mib(free));
                out.gauge("swap.used_mib", mib(used));
                out.gauge("swap.used_pct", percent(used as f64, total as f64));
            }
        }

        if let Some(now) = self.probe.vm_counters() {
            if let Some((seconds, before)) = self.previous.exchange(self.clock.now(), now) {
                let rate =
                    |out: &mut Points, key: &str, b: Option<u64>, n: Option<u64>, unit: u64| {
                        if let Some(grown) = b.zip(n).and_then(|(b, n)| growth(b, n)) {
                            out.gauge(key, per_second(grown.saturating_mul(unit), seconds));
                        }
                    };
                // pages to KiB at the page size of the kernel that counted them
                let page = now.page_size_kib.max(1);
                rate(
                    &mut out,
                    "swap.in_kib_s",
                    before.swap_in_pages,
                    now.swap_in_pages,
                    page,
                );
                rate(
                    &mut out,
                    "swap.out_kib_s",
                    before.swap_out_pages,
                    now.swap_out_pages,
                    page,
                );
                rate(
                    &mut out,
                    "vm.page_faults_s",
                    before.page_faults,
                    now.page_faults,
                    1,
                );
                rate(
                    &mut out,
                    "vm.major_faults_s",
                    before.major_faults,
                    now.major_faults,
                    1,
                );
                rate(
                    &mut out,
                    "vm.paged_in_kib_s",
                    before.pgpgin_kib,
                    now.pgpgin_kib,
                    1,
                );
                rate(
                    &mut out,
                    "vm.paged_out_kib_s",
                    before.pgpgout_kib,
                    now.pgpgout_kib,
                    1,
                );
                rate(
                    &mut out,
                    "vm.oom_kills_s",
                    before.oom_kills,
                    now.oom_kills,
                    1,
                );
            }
        }
        Samples::metrics(out.into_vec())
    }
}
