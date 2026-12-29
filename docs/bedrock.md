# Amazon Bedrock through Haltdog

**Claude Code** with a Bedrock API key (`CLAUDE_CODE_USE_BEDROCK`, `AWS_BEARER_TOKEN_BEDROCK` and `AWS_REGION` in its settings):
`npx haltdog setup` does everything below by itself. Claude Code on Google Cloud (`CLAUDE_CODE_USE_VERTEX`) works the same way.
The rest of this page is for agents you wrote.

Haltdog reads Bedrock's `converse` and `converse-stream` with every model, and `invoke` and `invoke-with-response-stream`
with Claude. `invoke` with another maker's model goes through unread, and Haltdog says so once a day: use `converse`.

**1. Add your region's address** to `~/.haltdog/haltdog.yaml`, then restart Haltdog:

```yaml
providers:
  bedrock:
    base_url: https://bedrock-runtime.us-east-1.amazonaws.com
    protocol: anthropic
    label: Amazon Bedrock
```

**2. Use a Bedrock API key.** A call signed with AWS keys (SigV4) is made out to the address it is sent to. It is sent to
Haltdog, so Amazon refuses it. A Bedrock API key (Bedrock console, "API keys") has no such signature. Haltdog passes it on
with the call and does not store it.

**3. Point the agent at Haltdog.** The Anthropic SDK:

```python
AnthropicBedrock(base_url="http://127.0.0.1:8787/bedrock", api_key=key, aws_region="us-east-1")
```

boto3 sends an API key over HTTPS only, and Haltdog listens on this computer over HTTP, so hand it the key yourself:

```python
client = boto3.client("bedrock-runtime", region_name="us-east-1", endpoint_url="http://127.0.0.1:8787/bedrock",
                      config=Config(signature_version=botocore.UNSIGNED))
client.meta.events.register("before-send.bedrock-runtime",
                            lambda request, **_: request.headers.__setitem__("Authorization", f"Bearer {key}"))
```

## Checked with

boto3 1.45.9 and anthropic 2.25.0 (`converse`, `converse_stream`, `invoke_model_with_response_stream`, `messages.stream`)
and Claude Code 2.1.358, against a stand-in for Bedrock on this computer: answers, stops, an ARN, and a tool call that takes
longer to write than the SDK waits. Not yet tried with a real AWS account.
