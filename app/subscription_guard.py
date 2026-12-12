"""Conservative preflight; not a billing authorization or inference engine."""
from decimal import Decimal, InvalidOperation

def subscription_guard(status, usage):
    if status.get("connected") is not True or status.get("account_type")!="chatgpt":
        return False,"ChatGPT account required"
    if usage.get("ordinaryUsageAllowed") is not True:
        return False,"Ordinary usage not allowed"
    limit=usage.get("rateLimits")
    if not isinstance(limit,dict) or limit.get("limitId")!="codex":
        return False,"Missing Codex limits"
    if limit.get("planType")!="plus" or limit.get("spendControlReached") is not False or "rateLimitReachedType" not in limit or limit["rateLimitReachedType"] is not None:
        return False,"Plan or spend status unavailable"
    credits=limit.get("credits")
    if not isinstance(credits,dict) or credits.get("hasCredits") is not False or credits.get("unlimited") is not False:
        return False,"Credit status not safe"
    try:
        if Decimal(str(credits.get("balance")))!=0:return False,"Credit balance not zero"
    except (InvalidOperation,ValueError):return False,"Unknown credit balance"
    for name in ("primary","secondary"):
        window=limit.get(name)
        value=window.get("usedPercent") if isinstance(window,dict) else None
        if type(value) not in (int,float) or not 0<=value<100:
            return False,"Limit exhausted or unknown"
    return True,"Preflight passed; inference authorization still required"
