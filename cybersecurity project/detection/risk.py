
def score_risk(signals):

    score = sum(
        weight for reason, weight in signals
    )

    score = min(score, 100)

    if score >= 60:
        level = "high"

    elif score >= 30:
        level = "medium"

    else:
        level = "low"

    return score, level

