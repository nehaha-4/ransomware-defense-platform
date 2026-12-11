import os

import pytest

from engine.monitoring.fs.entropy import file_shannon_entropy, shannon_entropy


def test_entropy_of_constant_bytes_is_zero():
    assert shannon_entropy(b"A" * 4096) == 0.0


def test_entropy_of_two_symbols_is_one_bit():
    assert shannon_entropy(b"AB" * 2048) == pytest.approx(1.0)


def test_entropy_of_all_byte_values_is_eight_bits():
    assert shannon_entropy(bytes(range(256)) * 16) == pytest.approx(8.0)


def test_random_file_has_high_entropy(tmp_path):
    path = tmp_path / "random.bin"
    path.write_bytes(os.urandom(256 * 1024))
    result = file_shannon_entropy(path)
    value = result.entropy if hasattr(result, "entropy") else result[0]
    assert value > 7.9


def test_text_file_has_low_entropy(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("quarterly report draft\n" * 2000, encoding="utf-8")
    result = file_shannon_entropy(path)
    value = result.entropy if hasattr(result, "entropy") else result[0]
    assert value < 5.0
