import unittest

from renewal_soak import Evidence


class SoakEvidence(unittest.TestCase):
    def test_renewal_counter_alone_does_not_prove_a_new_lease(self):
        result = Evidence()
        result.observe((1, 0, 60, 10000), ())
        result.observe((2, 0, 60, 10000), ())
        self.assertEqual(result.summary()['renewals'], 1)
        self.assertEqual(result.summary()['probed_extensions'], 0)

    def test_new_deadline_counts_after_both_protocols_and_dns_pass(self):
        result = Evidence()
        result.observe((1, 0, 60, 10000), ())
        result.observe((2, 0, 85, 10000), ('udp',))
        result.observe((2, 0, 85, 10000), ())
        result.observe((3, 0, 110, 20000), ())
        self.assertEqual(result.summary(), dict(
            rounds=4, failed_rounds=1, failures={'udp': 1}, renewals=2,
            renewal_failures=0, probed_extensions=2, port_changes=1))

    def test_missing_readiness_does_not_reset_the_baseline(self):
        result = Evidence()
        result.observe((1, 0, 60, 10000), ())
        result.observe(None, ('readiness',))
        result.observe((2, 1, 85, 10000), ())
        self.assertEqual(result.summary()['renewals'], 1)
        self.assertEqual(result.summary()['renewal_failures'], 1)
        self.assertEqual(result.summary()['failed_rounds'], 1)
