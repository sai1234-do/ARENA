import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).parent / "verification_engine.py"
spec = importlib.util.spec_from_file_location("verification_engine", MODULE_PATH)
ve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ve)


def test_input_validation_without_execution_is_inconclusive():
    result = ve.verify_attack(
        {"vulnerability": "INPUT_VALIDATION", "attack_name": "predict type test"},
        input_value="abc",
        valid_values=[1, 2, 3],
    )
    assert result["status"] == "INCONCLUSIVE"
    assert result["explicitly_verified"] is False
    assert result["verification_scope"] == "CONTROLLED_FIXTURE_ONLY"


def test_predict_string_repetition_is_not_claimed_as_observed_execution():
    # This is an illustrative expected Python behavior, not execution of an upload.
    result = ve.verify_attack(
        {"vulnerability": "INPUT_VALIDATION"},
        input_value="abc",
        valid_values=[1, 2, 3],
    )
    assert result["status"] == "INCONCLUSIVE"
    assert "uploaded application's observed behavior" in result["reason"]


def test_executed_target_can_be_checked_against_explicit_contract():
    result = ve.verify_attack(
        {"vulnerability": "INPUT_VALIDATION"},
        input_value="abc",
        source_executed=True,
        observed_output=None,
        observed_exception_type=None,
        expected_behavior="reject_non_numeric",
    )
    assert result["status"] == "FAIL"
    assert result["explicitly_verified"] is True


def test_expected_type_error_counts_as_rejection_only_when_contract_exists():
    result = ve.verify_attack(
        {"vulnerability": "INPUT_VALIDATION"},
        input_value="abc",
        source_executed=True,
        observed_exception_type="TypeError",
        expected_behavior="reject_non_numeric",
    )
    assert result["status"] == "PASS"
    assert result["explicitly_verified"] is True


def test_unknown_verifier_is_inconclusive():
    result = ve.verify_attack({"vulnerability": "SOME_NEW_CLASS"})
    assert result["status"] == "INCONCLUSIVE"
    assert result["explicitly_verified"] is False
