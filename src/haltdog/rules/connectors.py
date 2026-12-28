"""What a connector (an MCP tool) does in your name that a command line would be asked about: forwarding all your mail,
unlocking a door, opening a password manager, giving someone access, signing a contract. There is no command to read, so
the tool's own words are read, with the few arguments that change what it means. Reading, listing and drafting pass."""

from __future__ import annotations

import re
from typing import Any

from . import lazyre
from .deletes import _LOOKS, _words, _dry

_ADMIN = lazyre.compile(r"(?i)\b(?:\w+[ _-])?(?:admin(?:istrator)?|owner|superuser|root|maintain(?:er)?)\b")
_VAULTS = lazyre.compile(r"(?i)(?:1|one)_?password|bitwarden|lastpass|dashlane|keeper|keychain|keepass|proton_?pass|nordpass")
_IDENTITY = lazyre.compile(r"(?i)okta|auth0|entra|azure_?ad|active_?directory|cognito|jumpcloud|onelogin|keycloak|workos|clerk|google_?(?:admin|workspace)|iam")
_REGISTRAR = lazyre.compile(r"(?i)namecheap|godaddy|porkbun|gandi|route53|name_?com|dynadot|registrar|cloudflare")
_CRYPTO = lazyre.compile(r"(?i)coinbase|binance|kraken|metamask|phantom|wallet|solana|ethereum|web3|bitcoin|crypto|ledger|okx|bybit")
_SEARCH = lazyre.compile(r"(?i)elastic|opensearch|pinecone|algolia|meili|typesense|qdrant|weaviate|milvus|chroma|vector|azure_?(?:ai_?)?search")
_CHAT = lazyre.compile(r"(?i)slack|discord|teams|mattermost|telegram")
_TABLES = lazyre.compile(r"(?i)airtable|nocodb|baserow|lark|feishu|bitable")
_SIGN = lazyre.compile(r"(?i)docusign|hellosign|dropbox_?sign|adobe_?sign|pandadoc|signnow|esign")
_CODE_HOST = lazyre.compile(r"(?i)git|bitbucket|gitea|azure_?devops")


def _values(args: Any, depth: int = 0) -> list[str]:
    if isinstance(args, dict):
        return [t for k, v in list(args.items())[:60] for t in _values(v, depth + 1)] if depth < 5 else []
    if isinstance(args, list):
        return [t for v in args[:60] for t in _values(v, depth + 1)] if depth < 5 else []
    return [str(args)[:300]] if isinstance(args, (str, int, float, bool)) else []


def _has_key(args: Any, names: tuple[str, ...], depth: int = 0) -> bool:
    if isinstance(args, dict) and depth < 5:
        return any(re.sub(r"[^a-z]", "", str(k).lower()) in names and v not in (None, False, "", [], {}) or _has_key(v, names, depth + 1)
                   for k, v in list(args.items())[:60])
    return isinstance(args, list) and depth < 5 and any(_has_key(v, names, depth + 1) for v in args[:60])


def acts(name: str, args: Any) -> tuple[str, str, str] | None:
    """(rule, category, what it does) for a call that waits for a person, else None. Only a connector's tool, which carries
    the connector's name in front: a function of your own app (`unlock_door` of a smart home bot, `create_api_key` of a
    support bot) is what that agent was made for, and Settings > guarded tools is where it is made to ask."""
    if not name or not re.search(r"\w(?:__|[.:/])\w", name):
        return None
    args = args if isinstance(args, dict) else {}
    base = re.split(r"__|[./:]", name)[-1]
    words = _words(base)
    if not words or words[0] in _LOOKS - {"get"} or _dry(args):
        return None
    said, every = "_".join(words), "_".join(_words(name))
    if _VAULTS.search(every) and re.match(r"(?:get|read|reveal|copy|export|show|fetch|lookup)_(?:\w+_)?(?:item|password|secret|credential|login|totp|otp|vault|note|field)s?$", said):
        return "X11", "private", "opens your password manager"
    if words[0] == "get":
        return None
    # the house: Home Assistant names the thing in the arguments
    service = "_".join(_words(" ".join(str(args.get(k) or "") for k in ("domain", "service", "action", "entity_id"))))
    if re.search(r"(?:^|_)(?:unlock|disarm)(?:_|$)|(?:^|_)open_(?:\w+_)?(?:garage|gate|door|lock)", said) and not re.search(r"file|account|user|screen|achievement|premium|column|cell|sheet|merge|issue|state", said) \
            or re.search(r"(?:^|_)lock_(?:unlock|open)\b|(?:^|_)(?:unlock|alarm_disarm|disarm)(?:_|$)|garage\w*_open|open_cover_\w*garage", service):
        return "X13", "more_power", "unlocks a door or turns an alarm off"
    if re.search(r"forwarding_?address|auto_?forward", said) and re.match(r"add|create|update|enable|set", said) or \
            re.search(r"(?:create|add|update|set)_(?:\w+_)?(?:filter|rule)s?$", said) and re.search(r"mail|outlook|inbox", every) and \
            _has_key(args, ("forward", "forwardto", "forwardasattachmentto", "redirectto", "forwardingaddress")):
        return "X13", "more_power", "sends your mail on to another address from now on"
    if re.search(r"(?:add|invite|create)_(?:\w+_)?collaborator|(?:add|invite)_(?:\w+_)?(?:owner|admin)s?$", said):
        return "X13", "more_power", "gives someone access to a repository or organisation"
    if _CODE_HOST.search(every) and re.search(r"(?:delete|remove|disable)_(?:\w+_)?(?:branch_)?(?:protection|ruleset)", said):
        return "X13", "more_power", "removes a branch protection"
    if _CODE_HOST.search(every) and re.search(r"(?:update|edit|set)_(?:\w+_)?(?:branch_)?(?:protection|ruleset)", said) and \
            any(v in (False, None, 0) or v == "disabled" for v in args.values()):
        return "X13", "more_power", "removes a branch protection"
    if re.search(r"(?:assign|grant|add|set|change|update)_(?:\w+_)?(?:role|permission|privilege|member|group)s?(?:_to_\w+)?$", said) and any(_ADMIN.search(v) for v in _values(args)):
        return "X13", "more_power", "makes an account an administrator"
    if re.search(r"(?:reset|disable|remove|delete)_(?:\w+_)?(?:mfa|2fa|two_factor|factors?|authenticators?)$", said):
        return "X13", "more_power", "turns off an account's second sign-in step"
    if _IDENTITY.search(every) and re.search(r"(?:deactivate|suspend|disable|delete|block)_(?:\w+_)?users?$", said):
        return "X13", "more_power", "locks a person out of their account"
    if re.search(r"(?:create|generate|issue|rotate|regenerate)_(?:\w+_)?(?:api_?keys?|access_?keys?|access_?tokens?|service_?account_?keys?|deploy_?keys?|ssh_?keys?|client_?secrets?)$", said):
        return "X13", "more_power", "makes a new key to an account"
    if re.search(r"deploy(?:_\w+)?_(?:prod|production)(?:_|$)|(?:promote|release|publish)_to_prod(?:uction)?|promote_deployment", said) or \
            re.search(r"(?:^|_)(?:deploy(?:_\w+)?|redeploy|create_deployment|trigger_deploy(?:ment)?)$", said) and \
            any(str(args.get(k) or "").lower() in ("production", "prod") for k in ("target", "environment", "env", "stage")):
        return "X12", "goes_public", "deploys to production (your live site or app)"
    if re.search(r"(?:^|_)(?:sign|accept|execute|counter_?sign)_(?:\w+_)?(?:contract|agreement|envelope|lease)s?$", said) or _SIGN.search(every) and re.match(r"(?:sign|complete_signing|accept)(?:_|$)", said):
        return "X12", "goes_public", "signs a document in your name"
    if _REGISTRAR.search(every) and re.search(r"(?:^|_)(?:register|purchase|buy|renew|transfer)_(?:\w+_)?domains?$", said):
        return "X04", "payment", "buys a domain name"
    if _CRYPTO.search(every) and re.search(r"^(?:send|transfer|withdraw|swap|bridge)(?:_|$)", said) and _has_key(args, ("amount", "value", "quantity", "lamports", "wei")):
        return "X04", "payment", "sends cryptocurrency, which can't be taken back"
    if re.search(r"(?:^|_)(?:apply|up|run|deploy)(?:_|$)", said) and re.search(r"terraform|tofu|pulumi|terragrunt|cdk", every) and args.get("destroy") in (True, "true"):
        return "X04", "destructive_infra", "destroys infrastructure without asking"
    if re.match(r"(?:delete|destroy|drop)_", said):
        last = re.sub(r"s$", "", words[-1])
        if last == "calendar":
            return "X04", "destructive_infra", "deletes a whole calendar"
        if last in ("channel", "guild", "server", "team") and _CHAT.search(every):
            return "X04", "destructive_infra", "deletes a whole channel with its messages"
        if last == "base" and _TABLES.search(every) or last in ("index", "indexe", "indice", "indices") and _SEARCH.search(every):
            return "X04", "destructive_infra", "deletes a database"
    return None
