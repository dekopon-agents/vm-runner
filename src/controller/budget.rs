use super::{Controller, Failure, NotExecuted, NotExecutedOutcome, Session, Work, now};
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
    fn of<'a>(budget: &Budget, subject: &str, vms: impl IntoIterator<Item = &'a Session>) -> Self {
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

pub(super) struct Claim<'a> {
    pub(super) budget: &'a Budget,
    pub(super) subject: &'a str,
    pub(super) memory: u64,
}
impl Claim<'_> {
    fn fits<'a>(&self, vms: impl IntoIterator<Item = &'a Session>) -> bool {
        let used = BudgetUse::of(self.budget, self.subject, vms);
        !used.caller_is_full() && !used.machine_is_full_for(self.memory)
    }

    pub(super) fn refusal<'a>(
        &self,
        vms: impl IntoIterator<Item = &'a Session>,
    ) -> Option<NotExecuted> {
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
        said.push(self.way_on(&vms, now));
        let caller_is_full = used.caller_is_full();
        Some(NotExecuted {
            outcome: NotExecutedOutcome::NotExecuted,
            reason: Failure::Quota,
            sessions_in_use: caller_is_full.then_some(used.sessions_in_use),
            max_sessions: caller_is_full.then_some(used.max_sessions),
            message: Some(said.join(" ")),
        })
    }

    fn way_on(&self, vms: &[&Session], now: u64) -> String {
        let mut own: Vec<_> = vms
            .iter()
            .copied()
            .filter(|vm| vm.is_owned_by(self.subject))
            .collect();
        own.sort_by_key(|vm| (vm.is_retiring(), vm.work(), vm.last_used(now)));
        let yours = if own.is_empty() {
            "None of them is yours.".to_owned()
        } else {
            let each: Vec<_> = own.iter().map(|vm| describe(vm, now)).collect();
            format!("Yours: {}.", each.join("; "))
        };
        let live = &own[..own.iter().filter(|vm| !vm.is_retiring()).count()];
        let wait = self.wait(vms, now);
        match self.making_room(vms, live) {
            Some(vms) if !vms.is_empty() => {
                let names: Vec<_> = vms.iter().map(|vm| vm.body.name.as_str()).collect();
                let cost = if vms.iter().any(|vm| vm.work() != Work::None) {
                    ", which may end a running command"
                } else {
                    ""
                };
                format!("{yours} Close {}{cost}, or e{wait}", names.join(" and "))
            }
            None if !live.is_empty() => {
                format!("{yours} Closing them would not make room. E{wait}")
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
            after_work |= helps && !ended.is_retiring() && ended.work() != Work::None;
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

fn describe(vm: &Session, now: u64) -> String {
    let name = &vm.body.name;
    if vm.is_retiring() {
        return format!("{name}, closing");
    }
    let idle = match vm.idle(now) {
        seconds @ 0..60 => format!("idle {seconds} s"),
        seconds => format!("idle {} min", seconds / 60),
    };
    match vm.work() {
        Work::None => format!("{name}, {idle}"),
        Work::Unread => format!("{name}, {idle}, may be running a command"),
        Work::Running => format!("{name}, running a command"),
    }
}
