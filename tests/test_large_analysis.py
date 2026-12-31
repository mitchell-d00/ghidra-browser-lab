"""Larger owned inputs; this does not qualify physical device capacity."""
import unittest
import lab_analysis as lab


class LargeInputTests(unittest.TestCase):
    def test_new_limit_and_rejection(self):
        self.assertEqual(lab.MAX_BYTES, 32 * 1024 * 1024)
        with self.assertRaisesRegex(ValueError, '32 MiB'):
            lab.analyze(bytes(lab.MAX_BYTES + 1))

    def test_late_pattern_string_and_changes(self):
        offset = 9 * 1024 * 1024
        data = bytearray(offset + 64)
        note = b'LARGE_NOTE=ALDER\0'
        data[offset:offset + len(note)] = note
        original = bytes(data)
        data[-1] = 7
        report = lab.analyze(data, original=original, pattern='4C 41 52 47 45')
        self.assertEqual(report['size'], offset + 64)
        self.assertEqual(report['pattern']['offsets'], [offset])
        self.assertTrue(any(s['offset'] == offset and s['text'] == 'LARGE_NOTE=ALDER' for s in report['strings']))
        self.assertEqual(report['changes']['changedByteCount'], 1)
        self.assertEqual(report['changes']['offsets'], [len(data) - 1])
        self.assertLessEqual(len(report['entropyProfile']), 64)
