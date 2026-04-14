import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from compliance.risk_scorer import score_finding, calculate_overall_score, score_to_label

with open('tests/scorer_output.txt', 'w') as out:
    def p(text):
        print(text)
        out.write(text + "\n")

    p("=== Test 1: HARDCODED_SECRET HIGH finding ===")
    f1 = {"rule": "HARDCODED_SECRET", "severity": "HIGH"}
    s1 = score_finding(f1)
    p(f"Score: {s1} (Expected: 7.5)")

    p("\n=== Test 2: Overall Score Weighting ===")
    f_crit = {"rule": "PRIVILEGED_CONTAINER", "severity": "CRITICAL"}
    f_low = {"rule": "UNKNOWN_RULE", "severity": "LOW"}
    
    # 9.5 * 1.0 = 9.5
    f_crit["risk_score"] = score_finding(f_crit)
    # 2.5 * 0.85 = 2.1
    f_low["risk_score"] = score_finding(f_low)
    
    score_weighted = calculate_overall_score([f_crit, f_low])
    p(f"Scores individually: {f_crit['risk_score']} & {f_low['risk_score']}")
    p(f"Overall weighted calculation: {score_weighted}")
    p(f"Logic: Even though standard average is {(9.5 + 2.1)/2}, the 60% max weight drags the score up securely!")

    p("\n=== Test 3: Boundary Value Category Labels ===")
    boundaries = [9.0, 7.0, 4.0, 0.1, 0.0]
    for b in boundaries:
        p(f"{b} -> {score_to_label(b)}")

    p("\n=== Test 4: Empty Findings List ===")
    p(f"Empty list overall score: {calculate_overall_score([])} (Expected: 0.0)")
