"""Reusable wording for the rule-based investigation report."""

SUMMARY_TEMPLATE = (
    "{attack_type} activity from {ip} was detected with {severity} severity "
    "and confidence {score:.2f}."
)

NEXT_STEPS = {
    "sqli": [
        "Review the targeted endpoint and check whether database errors or data access followed.",
        "Validate input handling and parameterized database queries for the endpoint.",
    ],
    "xss": [
        "Review where the submitted content is displayed and check output encoding.",
        "Check for affected sessions or users if the payload was stored or rendered.",
    ],
    "brute_force": [
        "Review authentication outcomes and account activity for the source IP.",
        "Consider rate limiting the source and checking targeted accounts for compromise.",
    ],
    "traffic_spike": [
        "Compare request volume with the service baseline and review resource health.",
        "Check whether rate limiting or upstream traffic controls are needed.",
    ],
}
