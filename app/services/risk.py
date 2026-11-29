SEVERITY_BASE={'Critical':10.0,'High':8.0,'Medium':5.0,'Low':2.5,'Informational':0.5}
def calculate_risk(severity: str, confidence: str) -> float:
    base=SEVERITY_BASE.get(severity,0.5)
    factor={'High':1.0,'Medium':0.75,'Low':0.5}.get(confidence,0.5)
    return round(base*factor,2)
