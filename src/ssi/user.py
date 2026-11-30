"""UE / holder CLI for the SSI exchange (protocol in ue_client.py).

Measurement boundary: the timer starts immediately before the TCP
connection to the verifier is opened and stops when m6 (the JWT) has been
decrypted; the RAM monitor is started before the timer.
"""
import argparse
import json
import logging
import multiprocessing
import os
import sys

from dotenv import load_dotenv

from utils import *
from ue_client import run_session

parser = argparse.ArgumentParser(description="UE (holder) for the SSI exchange")
parser.add_argument("--verifier_ip", type=str, required=True)
parser.add_argument("--verifier_port", type=int, required=True)
parser.add_argument("--input_folder", type=str, required=True)
parser.add_argument("--ue_id", type=str, default="0",
                    help="UE identifier: selects inputs/ues/ue_<id>.json and names the log/RAM files")
parser.add_argument("--credential", type=str, default=None,
                    help="wallet file to use (default: inputs/ues/ue_<ue_id>.json, else inputs/user_input.json)")
parser.add_argument("--no_ram_monitor", action="store_true")
args = parser.parse_args()

os.makedirs("./logs", exist_ok=True)
logging.basicConfig(filename=f'./logs/user_{args.ue_id}.log', level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s', filemode='w')
load_dotenv()


def wallet_path():
    if args.credential:
        return args.credential
    p = f"{args.input_folder}/ues/ue_{args.ue_id}.json"
    return p if os.path.exists(p) else f"{args.input_folder}/user_input.json"


def user(wallet):
    if not args.no_ram_monitor:
        # started before the timer, so process creation is not measured
        multiprocessing.Process(target=monitor_ram, args=(os.getpid(), f"user_{args.ue_id}"), daemon=True).start()
    uri = {"siteId": os.getenv("REQ_SITE_ID"), "sliceId": os.getenv("REQ_SLICE_ID")}
    jwt_token, elapsed, volume_kb = run_session(wallet, args.verifier_ip, args.verifier_port, uri)
    logging.info(f"m6 received and decrypted successfully. Elapsed time: {elapsed}. "
                 f"Communication volume: {volume_kb} KBs")
    logging.info("m6 (JWT token) received (%d bytes)", len(jwt_token or ""))
    logging.info("RESULT: AUTHENTICATED")


if __name__ == '__main__':
    with open(wallet_path(), "r", encoding="utf-8") as f:
        wallet = json.load(f)
    try:
        user(wallet)
    except (ProtocolError, ConnectionError, OSError) as e:
        logging.info(f"Protocol aborted: {e!r}")
        logging.info("RESULT: REJECTED")
        sys.exit(1)
