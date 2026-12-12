from app.subscription_guard import subscription_guard

def test_preflight():
    status={"connected":True,"account_type":"chatgpt"}
    limit={"limitId":"codex","planType":"plus","spendControlReached":False,"rateLimitReachedType":None,"credits":{"hasCredits":False,"unlimited":False,"balance":"0"},"primary":{"usedPercent":0},"secondary":{"usedPercent":6}}
    usage={"ordinaryUsageAllowed":True,"rateLimits":limit}
    assert subscription_guard(status,usage)[0]
    limit["primary"]["usedPercent"]=100
    assert not subscription_guard(status,usage)[0]
    limit["primary"]["usedPercent"]=0
    limit["credits"]["hasCredits"]=True
    assert not subscription_guard(status,usage)[0]
    assert not subscription_guard(status,{})[0]
