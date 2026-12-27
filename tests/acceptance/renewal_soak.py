"""Evidence collection for the bounded live lease soak."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import time


SOAK_SECONDS = 1200
INTERVAL = 5


class Evidence:
    def __init__(self):
        self.rounds = 0
        self.failed_rounds = 0
        self.failures = Counter()
        self.baseline = self.latest = None
        self.probed_deadline = None
        self.probed_extensions = 0
        self.port_changes = 0

    def observe(self, lease, failures):
        self.rounds += 1
        self.failed_rounds += bool(failures)
        self.failures.update(failures)
        if lease is None:
            return
        if self.latest is not None and lease[3] != self.latest[3]:
            self.port_changes += 1
        if self.baseline is None:
            self.baseline = lease
            self.probed_deadline = lease[2]
        if not failures and lease[2] > self.probed_deadline:
            self.probed_extensions += 1
            self.probed_deadline = lease[2]
        self.latest = lease

    def summary(self):
        success, failed = (current - initial for current, initial in
                           zip((self.latest or (0, 0))[:2], (self.baseline or (0, 0))[:2]))
        return dict(rounds=self.rounds, failed_rounds=self.failed_rounds, failures=dict(self.failures),
                    renewals=success, renewal_failures=failed, probed_extensions=self.probed_extensions,
                    port_changes=self.port_changes)


def run(pairs, sample, report):
    evidence = {name: Evidence() for name in pairs}
    started = time.monotonic()
    deadline = started + SOAK_SECONDS
    due = started
    next_report = started
    with ThreadPoolExecutor(max_workers=len(pairs)) as pool:
        while True:
            time.sleep(max(0, min(due, deadline) - time.monotonic()))
            final_sample = time.monotonic() >= deadline
            probes = {name: pool.submit(sample, name) for name in pairs}
            for name, task in probes.items():
                evidence[name].observe(*task.result())
            now = time.monotonic()
            if now >= next_report or final_sample:
                report(int(now - started), {name: item.summary() for name, item in evidence.items()})
                next_report = now + 30
            if final_sample:
                break
            due = max(due + INTERVAL, now)
    return dict(elapsed=int(time.monotonic() - started),
                pairs={name: item.summary() for name, item in evidence.items()})
