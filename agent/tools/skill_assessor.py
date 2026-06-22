def assess_skill(label_counts: dict, total_commands: int,
                 login_attempts: int = 0, session_duration: float = 0) -> dict:

    score = 0
    reasons = []

    # Diversity of attack types used
    unique_categories = len([k for k, v in label_counts.items()
                              if k != "unknown" and v > 0])
    if unique_categories >= 4:
        score += 3
        reasons.append("Uses 4+ attack categories — advanced planning")
    elif unique_categories >= 2:
        score += 2
        reasons.append("Uses multiple attack categories")
    else:
        score += 1
        reasons.append("Focused on single attack type")

    # Persistence is a sign of sophistication
    if label_counts.get("persistence", 0) > 0:
        score += 3
        reasons.append("Attempts persistence — knows how to maintain access")

    # Lateral movement shows network awareness
    if label_counts.get("lateral_movement", 0) > 0:
        score += 2
        reasons.append("Lateral movement detected — network-aware attacker")

    # Exfiltration shows data theft intent
    if label_counts.get("exfiltration", 0) > 0:
        score += 2
        reasons.append("Exfiltration attempts — data theft intent")

    # Recon before attack = methodical
    recon = label_counts.get("recon", 0)
    if recon >= 3:
        score += 2
        reasons.append("Thorough reconnaissance — methodical approach")
    elif recon >= 1:
        score += 1
        reasons.append("Basic reconnaissance performed")

    # Command volume
    if total_commands >= 20:
        score += 2
        reasons.append("High command volume — persistent attacker")
    elif total_commands >= 10:
        score += 1

    # Brute force only = low skill
    if label_counts.get("brute_force", 0) > 0 and unique_categories == 1:
        score -= 2
        reasons.append("Only brute force — likely script kiddie")

    # Determine skill level
    if score >= 10:
        skill_level = "APT-level"
    elif score >= 7:
        skill_level = "Advanced"
    elif score >= 4:
        skill_level = "Intermediate"
    else:
        skill_level = "Script Kiddie"

    # Risk score out of 10
    risk_score = min(10.0, round(score * 0.8, 1))

    return {
        "skill_level": skill_level,
        "risk_score": risk_score,
        "score_breakdown": score,
        "reasons": reasons
    }


if __name__ == "__main__":
    test = assess_skill(
        label_counts={"recon": 5, "lateral_movement": 2, "exfiltration": 3, "persistence": 1},
        total_commands=15
    )
    print(test)
