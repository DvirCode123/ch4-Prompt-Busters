"""Checks the real LLM connection: agent -> enforcer -> lab stub -> provider.   python -m agent.llm_check
Needs AVL_GATEWAY_URL, AVL_SESSION_TOKEN and AVL_MODEL (the stub needs TF_BASE_URL and TF_API_KEY)."""
import os
import sys

from .llm import GatewayLLM

SAMPLE_TOOL = {"name": "get_weather", "description": "Get the weather of a city.",
               "params": {"city": "name of the city"}}


def run_checks(llm):
    """Returns a list of (title, passed, hint)."""
    results = []
    reply = llm.chat([{"role": "user", "content": "Answer with one word: pong"}], [])
    if reply.get("blocked") or reply.get("unauthorized") or reply.get("error"):
        hint = "no answer: check TF_BASE_URL, TF_API_KEY and AVL_MODEL in .env.avl, the login token, and the enforcer log"
        return [("the LLM answers a question", False, hint)]
    results.append(("the LLM answers a question", bool(reply.get("content")), "the answer was empty"))

    reply = llm.chat([{"role": "user", "content": "What is the weather in Paris? Use your tool."}], [SAMPLE_TOOL])
    results.append(("the LLM can ask for a tool (tool calling)", bool(reply.get("tool_calls")),
                    "this model does not call tools. The agent needs a model that does"))
    return results


def main():
    llm = GatewayLLM(os.environ["AVL_GATEWAY_URL"], os.environ["AVL_SESSION_TOKEN"], os.environ.get("AVL_MODEL", ""))
    failed = 0
    for title, passed, hint in run_checks(llm):
        print("PASS" if passed else "FAIL", "-", title, "" if passed else f"({hint})")
        failed += 0 if passed else 1
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
