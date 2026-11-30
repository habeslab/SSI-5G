#!/usr/bin/env python3
"""Enforcement point for an Open5GS core (used as the AS --enforce_cmd).

On a grant, the target slice (S-NSSAI + DNN) is added to the subscriber's
subscription in the UDR (Open5GS MongoDB), with the same document schema
as `open5gs-dbctl update_slice`. Until this happens the AMF rejects the
slice at registration (it is not subscribed), so admission to the slice
is fail-closed: a denial, an AS failure or a failure of this hook leave
the subscription untouched. The UDR change takes effect at the UE's next
registration (Open5GS does not push subscription changes to the AMF).

With --revoke the slice is removed instead (e.g. on credential revocation).

Environment (set by authz_server.py): SUPI, SITE_ID, SLICE_ID
Configuration: MONGO_URI (default mongodb://mongo/open5gs),
               SLICE_MAP json file {"<siteId>/<sliceId>": {"sst": 1, "sd": "000002", "dnn": "internet"}}
Exit status 0 = enforced; anything else = not enforced (the AS then denies).
In-process use: authz_server.py --enforce_module <this file> (persistent UDR connection).
"""
import json
import os
import sys
import time

from bson import ObjectId
from pymongo import MongoClient


class Open5gsUdrEnforcer:
    """In-process enforcement point with a persistent UDR connection (used by
    authz_server.py --enforce_module); the CLI below wraps the same logic."""

    def __init__(self, mongo_uri=None, slice_map=None):
        self.client = MongoClient(mongo_uri or os.getenv("MONGO_URI", "mongodb://mongo/open5gs"),
                                  serverSelectionTimeoutMS=2000)
        self.subs = self.client.get_default_database()["subscribers"]
        with open(slice_map or os.environ["SLICE_MAP"]) as f:
            self.slice_map = json.load(f)

    def __call__(self, supi, site_id, slice_id, revoke=False):
        """Returns (enforced: bool, message)."""
        target = self.slice_map.get(f"{site_id}/{slice_id}")
        if target is None:
            return False, f"no S-NSSAI mapped to slice {site_id}/{slice_id}"
        sst, sd, dnn = int(target["sst"]), str(target["sd"]), target["dnn"]
        imsi = supi[len("imsi-"):] if supi.startswith("imsi-") else supi
        doc = self.subs.find_one({"imsi": imsi}, {"slice": 1})
        if doc is None:
            return False, f"subscriber {imsi} not found"
        present = any(s.get("sst") == sst and s.get("sd") == sd for s in doc.get("slice", []))
        if revoke:
            if present:
                self.subs.update_one({"imsi": imsi}, {"$pull": {"slice": {"sst": sst, "sd": sd}}})
            return True, f"revoked S-NSSAI {sst}/{sd} for {imsi}"
        if not present:
            session = {"name": dnn, "type": 3, "_id": ObjectId(), "pcc_rule": [],
                       "ambr": {"uplink": {"value": 1, "unit": 3}, "downlink": {"value": 1, "unit": 3}},
                       "qos": {"index": 9, "arp": {"priority_level": 8, "pre_emption_capability": 1,
                                                   "pre_emption_vulnerability": 1}}}
            res = self.subs.update_one({"imsi": imsi}, {"$push": {"slice": {
                "sst": sst, "sd": sd, "default_indicator": False, "_id": ObjectId(), "session": [session]}}})
            if res.modified_count != 1:
                return False, "UDR update failed"
        return True, f"enforced S-NSSAI {sst}/{sd} DNN {dnn} for {imsi}"


def make_enforcer():
    """Factory looked up by authz_server.py --enforce_module."""
    return Open5gsUdrEnforcer()


def main():
    t0 = time.perf_counter()
    ok, msg = Open5gsUdrEnforcer()(os.environ["SUPI"], os.environ["SITE_ID"], os.environ["SLICE_ID"],
                                   revoke="--revoke" in sys.argv)
    print(f"{msg} in {(time.perf_counter() - t0) * 1000:.2f} ms")
    return 0 if ok else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # any failure => not enforced => AS denies
        print(f"enforcement error: {e!r}")
        sys.exit(1)
