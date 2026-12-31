from app import evaluate


def test_measured_result_is_up_to_date():
    """A rule change that adds or removes a miss has to show up in the published result."""
    current = evaluate.markdown(evaluate.evaluate())
    assert evaluate.RESULTS.read_text() == current, "Run python -m app.evaluate --write and review the difference."
