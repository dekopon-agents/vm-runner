use super::{Controller, Session, now};
use crate::config::Budget;
use poem_openapi::Object;

#[derive(Object)]
#[oai(rename_all = "camelCase")]
pub(crate) struct BudgetUse {
    #[oai(rename = "memoryMiB")]
    memory: u64,
    #[oai(rename = "memoryInUseMiB")]
    memory_in_use: u64,
    sessions_in_use: u64,
    max_sessions: u32,
}
impl BudgetUse {
    pub(super) fn of<'a>(
        budget: &Budget,
        subject: &str,
        vms: impl IntoIterator<Item = &'a Session>,
    ) -> Self {
        let mut used = Self::none(budget);
        for vm in vms {
            used.memory_in_use = used.memory_in_use.saturating_add(vm.memory);
            used.sessions_in_use += u64::from(vm.is_owned_by(subject));
        }
        used
    }
    pub(crate) fn none(budget: &Budget) -> Self {
        Self {
            memory: budget.memory.get(),
            memory_in_use: 0,
            sessions_in_use: 0,
            max_sessions: budget.per_caller.running.get(),
        }
    }
    fn caller_is_full(&self) -> bool {
        self.sessions_in_use >= u64::from(self.max_sessions)
    }
    fn machine_is_full_for(&self, memory: u64) -> bool {
        self.memory_in_use
            .checked_add(memory)
            .is_none_or(|total| total > self.memory)
    }
}
impl Controller {
    pub(crate) fn budget_use(&self, subject: &str) -> BudgetUse {
        let sessions = self.sessions.lock().expect("session registry poisoned");
        BudgetUse::of(&self.config.budget, subject, sessions.values())
    }
}

#[derive(Debug)]
pub(super) struct Full {
    pub(super) message: String,
    pub(super) sessions_in_use: Option<u64>,
    pub(super) max_sessions: Option<u32>,
}
impl Full {
    // Found at a start that was admitted: a disk that is deleted for room on paper could not be.
    pub(super) fn of_disks(most: u64, held: u64, needed: u64) -> Self {
        Self {
            message: format!(
                "This machine's VM disks may use {most} MiB, and running VMs and stopped ones whose disk cannot be deleted now hold {held}; this one needs {needed}. No disk was deleted. Send it again in a minute, and tell the operator if it is refused twice."
            ),
            sessions_in_use: None,
            max_sessions: None,
        }
    }
}
pub(super) struct Claim<'a> {
    pub(super) budget: &'a Budget,
    pub(super) subject: &'a str,
    pub(super) memory: u64,
    pub(super) disk: u64,
}
// Stopped VMs are not counted: their disks go when a drive needs the room.
fn disks_in_use<'a>(vms: impl IntoIterator<Item = &'a Session>) -> u64 {
    vms.into_iter()
        .map(Session::disk)
        .fold(0, u64::saturating_add)
}
impl Claim<'_> {
    fn fits<'a>(&self, vms: impl IntoIterator<Item = &'a Session, IntoIter: Clone>) -> bool {
        let vms = vms.into_iter();
        let used = BudgetUse::of(self.budget, self.subject, vms.clone());
        !used.caller_is_full()
            && !used.machine_is_full_for(self.memory)
            && !self.disks_are_full(disks_in_use(vms))
    }
    fn disks_are_full(&self, in_use: u64) -> bool {
        self.disk > 0 && in_use.saturating_add(self.disk) > self.budget.disks_mib()
    }

    pub(super) fn refusal<'a>(&self, vms: impl IntoIterator<Item = &'a Session>) -> Option<Full> {
        let vms: Vec<_> = vms.into_iter().collect();
        if self.fits(vms.iter().copied()) {
            return None;
        }
        let now = now();
        let used = BudgetUse::of(self.budget, self.subject, vms.iter().copied());
        let mut said = Vec::new();
        if used.caller_is_full() {
            said.push(format!(
                "Your limit is {} at once and you have {}.",
                vm_count(used.max_sessions.into()),
                used.sessions_in_use
            ));
        }
        if used.machine_is_full_for(self.memory) {
            said.push(format!(
                "This machine's VMs may use {} MiB and {} are in use; this one needs {}.",
                used.memory, used.memory_in_use, self.memory
            ));
        }
        let disks = disks_in_use(vms.iter().copied());
        let disks_are_full = self.disks_are_full(disks);
        if disks_are_full {
            said.push(format!(
                "This machine's VM disks may use {} MiB and running VMs hold {disks}, which is not deleted for room; this one needs {}.",
                self.budget.disks_mib(), self.disk
            ));
        }
        said.push(self.way_on(&vms, disks_are_full, now));
        let caller_is_full = used.caller_is_full();
        Some(Full {
            message: said.join(" "),
            sessions_in_use: caller_is_full.then_some(used.sessions_in_use),
            max_sessions: caller_is_full.then_some(used.max_sessions),
        })
    }

    fn way_on(&self, vms: &[&Session], disks_are_full: bool, now: u64) -> String {
        let mut own: Vec<_> = vms
            .iter()
            .copied()
            .filter(|vm| vm.is_owned_by(self.subject))
            .collect();
        own.sort_by_key(|vm| (vm.is_retiring(), vm.in_use(), vm.last_used(now)));
        let yours = if own.is_empty() {
            "None of them is yours.".to_owned()
        } else {
            let each: Vec<_> = own.iter().map(|vm| describe(vm, now)).collect();
            format!("Yours: {}.", each.join("; "))
        };
        let live = &own[..own.iter().filter(|vm| !vm.is_retiring()).count()];
        let wait = self.wait(vms, now);
        // A disk that was stopped for room would be the next one deleted for it.
        let stopping = !disks_are_full && live.iter().all(|vm| vm.keeps_its_disk());
        match self.making_room(vms, live) {
            Some(vms) if !vms.is_empty() => {
                let names: Vec<_> = vms.iter().map(|vm| full_name(vm)).collect();
                let whose = if vms.len() == 1 { "its" } else { "their" };
                let files = if stopping {
                    format!("keeps {whose} files")
                } else if vms.iter().any(|vm| vm.keeps_its_disk()) {
                    format!("deletes {whose} files")
                } else {
                    String::new()
                };
                let work = if vms.iter().any(|vm| vm.in_use()) {
                    "ends what it is running"
                } else {
                    ""
                };
                let costs: Vec<_> = [work, &files]
                    .into_iter()
                    .filter(|cost| !cost.is_empty())
                    .collect();
                let cost = if costs.is_empty() {
                    String::new()
                } else {
                    format!(", which {}", costs.join(" and "))
                };
                let end = if stopping { "Stop" } else { "Close" };
                format!("{yours} {end} {}{cost}, or e{wait}", names.join(" and "))
            }
            None if !live.is_empty() => {
                let ending = if stopping { "Stopping" } else { "Closing" };
                format!("{yours} {ending} them would not make room. E{wait}")
            }
            _ => format!("{yours} E{wait}"),
        }
    }

    // `own` starts with the VMs whose closing loses least, so those that would lose more are only
    // named when the rest would not do, and none are when those already closing will do.
    fn making_room<'s>(&self, vms: &[&Session], own: &[&'s Session]) -> Option<Vec<&'s Session>> {
        let enough = |closed: &[&Session]| {
            self.fits(
                vms.iter()
                    .copied()
                    .filter(|vm| !vm.is_retiring())
                    .filter(|vm| !closed.iter().any(|gone| std::ptr::eq(*gone, *vm))),
            )
        };
        let mut closed = (0..=own.len())
            .map(|n| &own[..n])
            .find(|closed| enough(closed))?
            .to_vec();
        for at in (0..closed.len()).rev() {
            let spared = closed.remove(at);
            if !enough(&closed) {
                closed.insert(at, spared);
            }
        }
        Some(closed)
    }

    fn wait(&self, vms: &[&Session], now: u64) -> String {
        let mut left = vms.to_vec();
        left.sort_by_key(|vm| std::cmp::Reverse(vm.ends_at(now)));
        let mut room_at = now;
        let mut after_work = false;
        while !self.fits(left.iter().copied())
            && let used = BudgetUse::of(self.budget, self.subject, left.iter().copied())
            && let Some(ended) = left.pop()
        {
            room_at = ended.ends_at(now);
            let helps = used.machine_is_full_for(self.memory) || ended.is_owned_by(self.subject);
            after_work |= helps && !ended.is_retiring() && ended.in_use();
        }
        let minutes = room_at.saturating_sub(now).div_ceil(60).max(1);
        if after_work {
            format!("xpect room in {minutes} min at the earliest.")
        } else {
            format!("xpect room in about {minutes} min if idle VMs stay idle.")
        }
    }
}

fn vm_count(count: u64) -> String {
    format!("{count} VM{}", if count == 1 { "" } else { "s" })
}

fn full_name(vm: &Session) -> String {
    format!("{}.{}", vm.body.profile, vm.body.name)
}

fn describe(vm: &Session, now: u64) -> String {
    let name = full_name(vm);
    if vm.is_retiring() {
        let ending = if vm.keeps_its_disk() {
            "stopping"
        } else {
            "closing"
        };
        return format!("{name}, {ending}");
    }
    if vm.in_use() {
        return format!("{name}, running a command or a copy");
    }
    match vm.idle(now) {
        seconds @ 0..60 => format!("{name}, idle {seconds} s"),
        seconds => format!("{name}, idle {} min", seconds / 60),
    }
}
