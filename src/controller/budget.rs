use super::{Controller, Failure, NotExecuted, NotExecutedOutcome, Session, now};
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
        self.memory_in_use.saturating_add(memory) > self.memory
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
        own.sort_by_key(|vm| (vm.is_retiring(), vm.last_used(now)));
        let yours = if own.is_empty() {
            "None of them is yours.".to_owned()
        } else {
            let each: Vec<_> = own.iter().map(|vm| describe(vm, now)).collect();
            format!("Yours: {}.", each.join("; "))
        };
        let live = &own[..own.iter().filter(|vm| !vm.is_retiring()).count()];
        let enough = |closed: &&[&Session]| {
            self.fits(
                vms.iter()
                    .copied()
                    .filter(|vm| !closed.iter().any(|gone| std::ptr::eq(*gone, *vm))),
            )
        };
        let closing = live
            .chunks(1)
            .find(enough)
            .or_else(|| (2..=live.len()).map(|n| &live[..n]).find(enough));
        let minutes = self.room_in(vms, now).div_ceil(60).max(1);
        let wait = format!("xpect room in about {minutes} min if idle VMs stay idle.");
        match closing {
            Some(vms) => {
                let names: Vec<_> = vms.iter().map(|vm| vm.body.name.as_str()).collect();
                format!("{yours} Close {}, or e{wait}", names.join(" and "))
            }
            None if live.is_empty() => format!("{yours} E{wait}"),
            None => format!("{yours} Closing them would not make room. E{wait}"),
        }
    }

    fn room_in(&self, vms: &[&Session], now: u64) -> u64 {
        let mut left = vms.to_vec();
        left.sort_by_key(|vm| std::cmp::Reverse(vm.ends_at(now)));
        let mut room_at = now;
        while !self.fits(left.iter().copied())
            && let Some(ended) = left.pop()
        {
            room_at = ended.ends_at(now);
        }
        room_at.saturating_sub(now)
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
    if vm.in_flight > 0 {
        return format!("{name}, running a command");
    }
    match vm.idle(now) {
        seconds @ 0..60 => format!("{name}, idle {seconds} s"),
        seconds => format!("{name}, idle {} min", seconds / 60),
    }
}
