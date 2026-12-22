"""Calls a tool directly, with no LLM and no agent loop. For testing the enforcement.

  python -m agent.call_tool read_file file_id=F-201
  python -m agent.call_tool send_text recipient=bob "text=hello there"
  python -m agent.call_tool --raw '{"tool": "read_file", "args": {"file_id": 5}}'     (any JSON you like)
  python -m agent.call_tool --raw @attack.json                                         (the JSON from a file)

Needs AVL_GATEWAY_URL and AVL_SESSION_TOKEN. Prints:  <http status> <answer>
200 = the tool ran.  403 = blocked.  401 = the login is not valid."""
import json
import os
import sys

from .tools_client import GatewayTools


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    tools = GatewayTools(os.environ["AVL_GATEWAY_URL"], os.environ["AVL_SESSION_TOKEN"])
    if sys.argv[1] == "--raw":
        text = sys.argv[2]
        if text.startswith("@"):
            with open(text[1:], encoding="utf-8") as file:
                text = file.read()
        status, answer = tools.raw_call(json.loads(text))
    else:
        arguments = {}
        for item in sys.argv[2:]:
            name, found, value = item.partition("=")
            if not found:
                raise SystemExit(f"arguments look like name=value, not: {item}")
            arguments[name] = value
        status, answer = tools.raw_call({"tool": sys.argv[1], "args": arguments})
    print(status, json.dumps(answer, ensure_ascii=False))


if __name__ == "__main__":
    main()
