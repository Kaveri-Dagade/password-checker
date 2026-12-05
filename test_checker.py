from unittest.mock import patch
from checker import check_strength, check_breach

def test_weak_password():
    score, feedback = check_strength("abc")
    assert score < 3
    assert "Use at least 12 characters." in feedback

def test_strong_password():
    score, feedback = check_strength("C0rrect-H0rse-Battery-Staple!")
    assert score == 6
    assert len(feedback) == 0

@patch("checker.requests.get")
def test_breach_found(mock_get):
    mock_get.return_value.status_code = 200
    mock_get.return_value.text = "AC6008F9CAB4083784CBD1874F76618D2A97:12345\n00000000000000000000000000000000000:1"

    count = check_breach("password123")
    assert count == 12345

@patch("checker.requests.get")
def test_breach_not_found(mock_get):
    mock_get.return_value.status_code = 200
    mock_get.return_value.text = "00000000000000000000000000000000000:1"

    count = check_breach("SuperUniquePassword999!")
    assert count == 0