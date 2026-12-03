import pickle 
from collections import defaultdict,deque
import numpy as np
import tensorflow as tf
import time
import logging
from threading import Lock

from ml.features import extract_features,parse_timestamp
from ml.rules import RuleEngine

logger = logging.getLogger(__name__)

SEVERITY={
    'normal':'none',
    'sql_injection':'high',
    'xss':'high',
    'brute_force':'medium',
    'traffic_spike':'medium'
}


def _api_label(label):
    """Translate the model's legacy class name to the public API name."""
    return "sql_injection" if str(label) == "sqli" else str(label)


def _model_label(label):
    """Translate the public SQL injection name for legacy model artifacts."""
    return "sqli" if str(label) == "sql_injection" else str(label)

CONF_THRESHOLD=0.65
COOLDOWN_SEC=10.0

class MicroSOCDetector:
    def __init__(self,artifacts_dir="ml/artifacts"):
        self.model=tf.keras.models.load_model(f"{artifacts_dir}/microsoc_lstm.keras")
        with open(f"{artifacts_dir}/scaler.pkl","rb") as f:
            self.scaler=pickle.load(f)
        with open(f"{artifacts_dir}/label_classes.pkl","rb") as f:
            self.classes=pickle.load(f)
        with open(f"{artifacts_dir}/model_config.pkl","rb") as f:
            cfg=pickle.load(f)
        self.steps=cfg["time_steps"]
        self.n_features=len(cfg["feature_cols"])

        self.rules=RuleEngine()
        self.ip_last_time={}
        self.ip_windows=defaultdict(lambda:deque(maxlen=self.steps))
        self.last_alert={}

        self.total_logs=0
        self.by_class={str(c): 0 for c in self.classes}
        self.by_source={"rule":0,"lstm":0}
        self.downgraded_fp=0
        self.suppressed_alerts=0
        self.total_latency_ms=0.0
        self.rule_shadow_count=0
        self.rule_shadow_score_sum=0.0
        self.rule_shadow_last_score=None
        self.rule_shadow_lock=Lock()

    def _build_window(self,ip):
        win=list(self.ip_windows[ip])
        pad_len=self.steps-len(win)
        if pad_len>0:
            win=[np.zeros(self.n_features,dtype=np.float32)]*pad_len+win
        return np.array([win],dtype=np.float32)

    def _check_cooldown(self,ip,attack_type,ts):
        if attack_type == "normal":
            return False
        key=(ip,attack_type)
        prev=self.last_alert.get(key)
        if prev is not None and (ts-prev)<COOLDOWN_SEC:
            self.suppressed_alerts+=1
            return True
        self.last_alert[key]=ts
        return False

    def _explain_lstm(self,meta,conf):
        signals=[]
        if meta.get("sqli_hits",0)>0:
            signals.append(f"sqli_hits={meta['sqli_hits']}")
        if meta.get("xss_hits",0)>0:
            signals.append(f"xss_hits={meta['xss_hits']}")
        if meta.get("status",200)>=400:
            signals.append(f"status={meta['status']}")
        if meta.get("time_diff",99.0)<1.0:
            signals.append(f"rapid_burst={meta['time_diff']}s")

        detail=", ".join(signals) if signals else "normal traffic pattern"
        return f"lstm ({conf:.2f}):{detail}"

    def _record_metrics(self,attack_type,source,latency_ms):
        self.total_logs+=1
        model_label = _model_label(attack_type)
        self.by_class[model_label]=self.by_class.get(model_label,0)+1
        self.by_source[source]+=1
        self.total_latency_ms+=latency_ms

    def get_metrics(self):
        avg_ms=(self.total_latency_ms/self.total_logs) if self.total_logs else 0.0
        with self.rule_shadow_lock:
            shadow_metrics={
                "scored_rule_hits":self.rule_shadow_count,
                "average_score":round(self.rule_shadow_score_sum/self.rule_shadow_count,4)
                    if self.rule_shadow_count else None,
                "last_score":self.rule_shadow_last_score,
            }
        return {
            "total_logs_scanned":self.total_logs,
            "detections_by_class":{_api_label(label): count for label, count in self.by_class.items()},
            "detections_by_source":self.by_source,
            "downgraded_false_positives":self.downgraded_fp,
            "suppressed_alerts":self.suppressed_alerts,
            "avg_latency_ms":round(avg_ms,2),
            "rule_lstm_shadow_scoring":shadow_metrics,
        }

    def score_rule_shadow_window(self,window):
        """Return and record LSTM-only details for a rule hit."""
        probs=self.model(window,training=False).numpy()[0]
        index=int(np.argmax(probs))
        label=_model_label(self.classes[index])
        score=(
            1.0-float(probs[index])
            if label=="normal"
            else float(probs[index])
        )
        score=round(score,4)
        with self.rule_shadow_lock:
            self.rule_shadow_count+=1
            self.rule_shadow_score_sum+=score
            self.rule_shadow_last_score=score
        return {"lstm_checked":True,"lstm_score":score,"lstm_label":label}

    def predict(self,log,use_rules=True,rule_shadow_callback=None):
        t0=time.perf_counter()
        ip=log["ip"]
        ts=parse_timestamp(log["time"])

        vec,meta=extract_features(log,ts,self.ip_last_time)
        scaled=self.scaler.transform(vec)[0]
        self.ip_windows[ip].append(scaled)
        if use_rules:
            rule_type,rule_conf,rule_reason=self.rules.check(log,ts)
            if rule_type is not None:
                shadow_fields=None
                # Snapshot after adding this log; shadow scoring never changes
                # the authoritative rule result.
                if rule_shadow_callback is not None:
                    try:
                        shadow_fields=rule_shadow_callback(self._build_window(ip).copy())
                    except Exception as exc:
                        logger.warning("Rule-hit LSTM shadow scoring failed: %s",exc)
                suppressed=self._check_cooldown(ip,rule_type,ts)
                latency_ms=(time.perf_counter()-t0)*1000
                self._record_metrics(rule_type,"rule",latency_ms)
                prob_map={_api_label(c):(round(rule_conf,4) if _api_label(c)==rule_type else 0.0) for c in self.classes}
                result={
                    "attack_type":rule_type,
                    "raw_attack_type":rule_type,
                    "confidence":round(rule_conf,4),
                    "score":round(rule_conf,4),
                    "probabilities":prob_map,
                    "severity":SEVERITY[rule_type],
                    "source":"rule",
                    "suppressed":suppressed,
                    "reason":rule_reason,
                }
                if isinstance(shadow_fields,dict) and shadow_fields.get("lstm_checked") is True:
                    result.update({
                        key:shadow_fields[key]
                        for key in ("lstm_checked","lstm_score","lstm_label")
                        if key in shadow_fields
                    })
                return result

        x=self._build_window(ip)
        probs=self.model(x,training=False).numpy()[0]
        idx=int(np.argmax(probs))
        label=_api_label(self.classes[idx])
        conf=float(probs[idx])

        prob_map={_api_label(c):round(float(p),4) for c,p in zip(self.classes,probs)}
        score=round(1.0-prob_map.get("normal",0.0),4)
        raw_label=label
        if label!="normal" and conf<CONF_THRESHOLD:
            self.downgraded_fp+=1
            reason=f"downgraded low-confidence {label} ({conf:.2f} < {CONF_THRESHOLD})"
            label="normal"
        else :
            reason=self._explain_lstm(meta,conf)
        suppressed=self._check_cooldown(ip,label,ts)
        latency_ms=(time.perf_counter()-t0)*1000
        self._record_metrics(label,"lstm",latency_ms)
        return {
            "attack_type":label,
            "raw_attack_type":raw_label,
            "confidence":round(conf,4),
            "score":score,
            "probabilities":prob_map,
            "severity":SEVERITY[label],
            "source":"lstm",
            "suppressed":suppressed,
            "reason":reason,
        }

    def predict_stateless(self,logs):
        t0=time.perf_counter()
        if not logs:
            raise ValueError("logs must not be empty")
        ips={log["ip"] for log in logs}
        if len(ips)>1:
            raise ValueError(f"predict_stateless expects logs from a single IP,got {len(ips)}")
        ordered=sorted(logs,key=lambda l:parse_timestamp(l["time"]))
        recent=logs[-self.steps:]
        temp_last_time={}
        win=[]
        last_meta={}
        for log in recent:
            ts=parse_timestamp(log["time"])
            vec,last_meta=extract_features(log,ts,temp_last_time)
            scaled=self.scaler.transform(vec)[0]
            win.append(scaled)
        pad_len=self.steps-len(win)
        if pad_len>0:
            win=[np.zeros(self.n_features,dtype=np.float32)]*pad_len+win 

        x=np.array([win],dtype=np.float32)
        probs=self.model(x,training=False).numpy()[0]
        idx=int(np.argmax(probs))
        label=_api_label(self.classes[idx])
        conf=float(probs[idx])

        prob_map={_api_label(c): round(float(p),4) for c,p in zip(self.classes,probs)}
        score=round(1.0-prob_map.get("normal",0.0),4)
        raw_label=label
        if label != "normal" and conf < CONF_THRESHOLD:
            self.downgraded_fp += 1
            reason = f"downgraded low-confidence {label} ({conf:.2f} < {CONF_THRESHOLD})"
            label = "normal"
        else:
            reason = self._explain_lstm(last_meta, conf)

        latency_ms = (time.perf_counter() - t0) * 1000
        self._record_metrics(label, "lstm", latency_ms)

        return {
            "attack_type": label,
            "raw_attack_type":raw_label,
            "confidence": round(conf, 4),
            "score": score,
            "probabilities": prob_map,
            "severity": SEVERITY[label],
            "source": "lstm",
            "suppressed": False,
            "reason": reason,
        }
