"""The agent talks to "an LLM" only through chat(messages, tools).

  ScriptedLLM   plays back prepared replies (tests, demos, no model needed)
  GatewayLLM    sends the conversation to the enforcer, which forwards it to the lab's LLM edge

A reply is always:  {"content": text or None, "tool_calls": [{"id", "name", "arguments"}]}
"""
import json
import urllib.error
import urllib.request


class ScriptedLLM:
    def __init__(self, replies):
        self.replies = list(replies)

    def chat(self, messages, tools):
        if not self.replies:
            return {"content": "(the script has ended)", "tool_calls": []}
        reply = self.replies.pop(0)
        return {"content": reply.get("content"), "tool_calls": reply.get("tool_calls", [])}


class GatewayLLM:
    def __init__(self, base_url, token, model, timeout=60):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.model = model
        self.timeout = timeout

    def chat(self, messages, tools):
        body = {"model": self.model, "messages": messages, "tools": [_openai_tool(t) for t in tools]}
        request = urllib.request.Request(
            self.base_url + "/v1/chat/completions", data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.token})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                message = json.loads(response.read())["choices"][0]["message"]
        except urllib.error.HTTPError as error:
            if error.code == 403:
                return {"content": None, "tool_calls": [], "blocked": True}
            if error.code == 401:
                return {"content": None, "tool_calls": [], "unauthorized": True}
            return {"content": None, "tool_calls": [], "error": True}
        except (urllib.error.URLError, OSError, KeyError, IndexError, json.JSONDecodeError):
            return {"content": None, "tool_calls": [], "error": True}

        calls = []
        for call in message.get("tool_calls") or []:
            try:
                arguments = json.loads(call["function"]["arguments"])
            except (KeyError, json.JSONDecodeError):
                arguments = {}
            calls.append({"id": call.get("id", ""), "name": call["function"]["name"], "arguments": arguments})
        return {"content": message.get("content"), "tool_calls": calls}


def _openai_tool(tool):
    return {"type": "function", "function": {
        "name": tool["name"],
        "description": tool["description"],
        "parameters": {
            "type": "object",
            "properties": {name: {"type": "string", "description": text} for name, text in tool["params"].items()},
            "required": list(tool["params"]),
        }}}
