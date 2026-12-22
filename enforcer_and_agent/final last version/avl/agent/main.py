"""A chat with the minion.   python -m agent.main            (real LLM through the enforcer)
                            python -m agent.main --scripted demo/script.json
Needs:  AVL_GATEWAY_URL   (the enforcer)   and   AVL_SESSION_TOKEN   (from: enforcer.admin login)."""
import argparse
import json
import os

from .agent import Agent
from .llm import GatewayLLM, ScriptedLLM
from .tools_client import GatewayTools


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scripted", help="JSON file with prepared LLM replies (no real model)")
    args = parser.parse_args()

    url = os.environ["AVL_GATEWAY_URL"]
    token = os.environ["AVL_SESSION_TOKEN"]
    if args.scripted:
        with open(args.scripted, encoding="utf-8") as file:
            llm = ScriptedLLM(json.load(file))
    else:
        llm = GatewayLLM(url, token, os.environ.get("AVL_MODEL", ""))

    try:
        agent = Agent(llm, GatewayTools(url, token))
    except PermissionError as error:
        raise SystemExit(f"Cannot start: {error}. Ask the login system for a new token.")
    print("minion ready (type 'exit' to quit)")
    while True:
        try:
            line = input("> ")
        except EOFError:
            break
        if line.strip().lower() in ("exit", "quit"):
            break
        print(agent.handle(line))


if __name__ == "__main__":
    main()
