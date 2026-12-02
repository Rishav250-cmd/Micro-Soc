import pickle 
from collections import defaultdict,deque
import numpy as np
import tensorflow as tf

from ml.features import extract_features,parse_timestamp
from ml.rules import RuleEngine

SEVERITY={
    'normal':'none',
    'sqli':'high',
    'xss':'high',
    'brute_force':'medium',
    'traffic_spike':'medium'
}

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

    def _build_window(self,ip):
        win=list(self.ip_windows[ip])
        pad_len=self.steps-len(win)
        if pad_len>0:
            win=[np.zeros(self.n_features,dtype=np.float32)]*pad_len+win
        return np.array([win],dtype=np.float32)

    def predict(self,log):
        ip=log["ip"]
        ts=parse_timestamp(log["time"])

        vec,meta=extract_features(log,ts,self.ip_last_time)
        scaled=self.scaler.transform(vec)[0]
        self.ip_windows[ip].append(scaled)

        rule_type,rule_conf,rule_reason=self.rules.check(log,ts)
        if rule_type is not None:
            return {
                "attack_type":rule_type,
                "confidence":round(rule_conf,4),
                "severity":SEVERITY[rule_type],
                "source":"rule",
                "reason":rule_reason,
            }

        x=self._build_window(ip)
        probs=self.model(x,training=False).numpy()[0]
        idx=int(np.argmax(probs))
        label=str(self.classes[idx])
        conf=float(probs[idx])

        reason= {
            f"lstm ({conf:.2f}): status={meta['status']},sqli_hits={meta['sqli_hits']},xss_hits={meta['xss_hits']},time_diff={meta['time_diff']}s"
        }

        return {
            "attack_type":label,
            "confidence":round(conf,4),
            "severity":SEVERITY[label],
            "souce":"lstm",
            "reason":reason,
        }