"""Deleting something big through a connector: an MCP tool, a cloud API tool, or a cloud's own command line.

``mcp__supabase__delete_project`` removes as much as ``supabase projects delete`` does, but there is no command to read:
only a name and a few arguments. So the name is read as words, and a tool that says it deletes a whole database, project,
repository, bucket or server waits for a person (X04, ask). Deleting one record, file, event or message does not."""

from __future__ import annotations

import re
from typing import Any

from . import lazyre

_VERBS = {"delete", "destroy", "drop", "remove", "purge", "wipe", "erase", "nuke", "terminate", "deprovision", "obliterate", "del",
          "rm", "rb", "empty", "clear", "reset", "truncate"}
_BIG = {"database", "db", "project", "repository", "repo", "bucket", "cluster", "instance", "namespace", "table", "collection",
        "schema", "volume", "disk", "droplet", "server", "vm", "machine", "app", "application", "service", "site", "website",
        "workspace", "organization", "organisation", "org", "tenant", "account", "zone", "domain", "stack", "keyspace", "dataset",
        "warehouse", "drive", "vault", "mailbox", "environment", "linode", "nodepool", "snapshot", "backup", "group", "d1", "r2"}
# with a word that has a smaller meaning elsewhere, only the clear cases
_ONLY = {
    "remove": _BIG - {"group", "app", "table", "stack", "domain", "environment", "account", "org", "service", "server", "instance",
                      "collection", "drive", "disk", "volume", "site", "workspace"},  # out of a list, not for good
    "empty": {"bucket", "trash", "drive", "mailbox", "database", "db", "table", "collection"},
    "clear": {"database", "db", "table", "collection", "bucket", "mailbox"},
    "reset": {"database", "db"},
    "terminate": {"instance", "server", "cluster", "vm", "machine", "environment", "account", "workspace", "droplet"},
    "del": {"database", "db", "bucket", "project", "repo", "repository"},
}
_TAIL = {"by", "id", "ids", "name", "names", "all", "permanently", "forever", "force", "now", "batch", "bulk", "many", "v1", "v2",
         "v3", "tool", "async", "command", "cascade"}
_FROM = {"from", "in", "of", "to", "on", "for", "with", "at"}
_WHOLE = lazyre.compile(r"^(?:flush_?all|flush_?db|empty_(?:the_)?trash|drop_all(?:_\w+)?|(?:delete|remove|purge|wipe|erase)_(?:everything|all(?:_data)?))$")
_DESTROY = lazyre.compile(r"\b(?:terraform|tofu|opentofu|pulumi|cdk|terragrunt|sst|serverless|infra|infrastructure)\b")
_LOOKS = {"get", "list", "read", "search", "find", "check", "describe", "show", "preview", "simulate", "plan", "estimate", "can",
          "is", "undo", "restore", "test", "validate", "count", "view", "confirm", "cancel", "undelete"}
_ACTION = ("operation_name", "operation", "operationName", "action", "api_name", "method_name", "verb")
_KIND = ("resource", "resource_type", "resourceType", "type", "kind", "object", "object_type", "entity", "entity_type", "target_type")
_DRY = ("dry_run", "dryRun", "dryrun", "preview", "simulate", "validate_only", "DryRun")
_DOC = lazyre.compile(r"(?i)doc|sheet|slide|presentation|page|block|cell|file_?name|row")
# in a cluster these hold others or data; a pod or a deployment is made again from its file
_KUBE = {"namespace", "ns", "persistentvolume", "persistentvolumeclaim", "pv", "pvc", "node", "crd", "customresourcedefinition",
         "statefulset", "secret"}
_CLOUD_CLI = lazyre.compile(
    r"(?:^|[;|&(\n])[^\S\n]*+(?:sudo\s+)?(?:npx\s+(?:-y\s+)?|bunx\s+|pnpm\s+dlx\s+)?(?P<cli>doctl|wrangler|railway|firebase|az|netlify|scw|hcloud|"
    r"linode-cli|vultr-cli|exo|ibmcloud|oci|aliyun|tccli|pscale|turso|neonctl|neon|supabase|planetscale|atlas|convex|render|upstash|northflank|koyeb|"
    r"clever|dokku|eksctl|cf|databricks|snow|bq|influx|appwrite|nhost|xata|"
    r"cockroach|ccloud|confluent|algolia|heroku|flyctl|fly|vercel)\s+(?P<rest>[^;|&\n]{3,300})")


def _one(word: str) -> str:
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    return word[:-1] if word.endswith("s") and not word.endswith("ss") else word


def _words(name: str) -> list[str]:
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name)
    return [w for w in re.split(r"[^a-z0-9]+", n.lower()) if w]


def big(words: list[str]) -> str:
    """What a name says is deleted for good: ``["delete", "all", "projects"]`` is "project"."""
    if not words or words[0] in _LOOKS:
        return ""
    at = next((i for i, w in enumerate(words) if w in _VERBS), None)
    if at is None or at and words[at - 1] in ("soft", "un", "not", "no"):
        return ""
    verb = words[at]
    allowed = _ONLY.get(verb, _BIG)
    after = words[at + 1:]
    cut = next((i for i, w in enumerate(after) if w in _FROM), None)
    if cut is not None:
        if verb == "remove":  # remove_user_from_project
            return ""
        after = after[:cut]
    while after and (after[-1] in _TAIL or after[-1].isdigit()):
        after = after[:-1]
    if after:
        last = _one(after[-1])
        return last if last in allowed and len(after) <= 5 else ""
    before = [w for w in words[:at] if w not in _TAIL]
    last = _one(before[-1]) if before else ""
    return last if last in allowed else ""


def _a(what: str) -> str:
    what = {"d1": "database", "db": "database", "repo": "repository", "org": "organization", "organisation": "organization", "vm": "machine",
            "group": "resource group", "r2": "bucket", "linode": "server", "droplet": "server", "website": "site", "application": "app",
            "nodepool": "node pool"}.get(what, what)
    return ("an " if what[0] in "aeio" else "a ") + what


def _dry(args: dict[str, Any]) -> bool:
    return any(args.get(k) in (True, "true", "True", 1) for k in _DRY)


_HOSTING = lazyre.compile(r"\b(?:railway|render|fly|koyeb|northflank|zeabur|heroku|digitalocean|vercel|netlify|coolify|dokploy)\b")
_REMOVED = lazyre.compile(r"^(?:remove_(service|app|volume|site|server|environment|stack)|(service|app|volume|site|server|environment|stack)_remove)$")


def by_tool(name: str, args: Any) -> str:
    """Why a connector's call waits for a person, or ""."""
    if not name:
        return ""
    args = args if isinstance(args, dict) else {}
    if _dry(args):
        return ""
    base = re.split(r"__|[./:]", name)[-1]
    words = _words(base)
    if not words or words[0] in _LOOKS:
        return ""
    joined = "_".join(words)
    if _WHOLE.match(joined):
        return f"empties or deletes everything with the `{name}` tool"
    every = " ".join(_words(name))
    if words[-1] == "destroy" and _DESTROY.search(every):
        return f"destroys infrastructure with the `{name}` tool"
    kind = next((args[k] for k in _KIND if isinstance(args.get(k), str) and args[k]), "")
    if words[-1] in ("delete", "destroy") or words[0] in ("delete", "destroy") and words[-1] in ("resource", "object", "entity"):
        kinds = _words(kind)
        if kinds and "kubectl" in every or "kube" in every or "k8s" in every:
            if kinds and _one(kinds[-1]) in _KUBE:
                return f"deletes {_a(_one(kinds[-1]))} for good with the `{name}` tool"
        elif kinds and _one(kinds[-1]) in _BIG:
            return f"deletes {_a(_one(kinds[-1]))} for good with the `{name}` tool"
    what = big(words)
    if not what and _HOSTING.search(every) and (removed := _REMOVED.match(joined)):  # Railway's `service_remove`
        what = removed[1] or removed[2]
    if what == "table" and any(_DOC.search(str(k)) for k in args):  # a table on a page
        what = ""
    if what == "group" and not re.search(r"(?i)azure|resource|\baz\b", every):  # a group of tabs or of labels
        what = ""
    if what:
        return f"deletes {_a(what)} for good with the `{name}` tool"
    for k in _ACTION:
        if isinstance(args.get(k), str) and len(args[k]) < 80:
            said = _words(args[k])
            what = big(said + (_words(kind) if len(said) == 1 else []))
            if what and what != "group":
                return f"deletes {_a(what)} for good with the `{name}` tool (`{args[k]}`)"
    return ""


def by_code(method: str) -> str:
    """The same for a cloud's own library: ``delete_db_instance``, ``DeleteBucket``."""
    what = big(_words(method))
    return f"deletes {_a(what)} for good" if what and what != "group" else ""


# the clouds' PowerShell commands: Remove-AzResourceGroup, Remove-S3Bucket, Remove-EC2Instance, Remove-GcsBucket
_CMDLET = lazyre.compile(r"(?i)(?:^|[;|&(\n{])[^\S\n]*+Remove-(Az|S3|EC2|RDS|DDB|EKS|ECS|EFS|R53|ORG|CFN|Gc[a-z]{0,3})([A-Za-z0-9]{2,40})\b([^;|&\n]{0,300})")


# Windows and Microsoft 365: an account, a mailbox, a virtual machine, every built-in app
_WINDOWS_CMDLET = lazyre.compile(
    r"(?i)(?:^|[;|&(\n{])[^\S\n]*+(?P<c>Remove-(?:ADUser|ADGroup|ADComputer|ADObject|ADOrganizationalUnit|Mailbox|UnifiedGroup|DistributionGroup|MsolUser|AzureADUser|"
    r"MgUser|MgGroup|MgApplication|MgSite|EntraUser|EntraGroup|PnPList|PnPTenantSite|SPOSite|SPOUser|Team|LocalUser|VM|VHD|VirtualDisk|StoragePool|Partition|SqlDatabase|DbaDatabase))\b"
    r"(?P<rest>[^;|&\n]{0,300})")
_WINDOWS_THINGS = (("disk", re.compile(r"(?i)vhd|virtualdisk|storagepool|partition")), ("virtual machine", re.compile(r"(?i)-vm$")),
                   ("database", re.compile(r"(?i)database$")), ("mailbox", re.compile(r"(?i)mailbox$")), ("site", re.compile(r"(?i)site$|list$")),
                   ("user group", re.compile(r"(?i)group$|unit$|team$")), ("computer", re.compile(r"(?i)computer$|object$|application$")))
_EVERY_APP = lazyre.compile(r"(?i)\bGet-AppxPackage(?:\s+-AllUsers)?\s*\|\s*Remove-AppxPackage\b")


# storage, queue, cluster and database programs with words of their own; one command each, up to the next separator
_TO = r"[^;|&\n]{0,300}?"
_AT = r"(?:^|[;|&(\n])[^\S\n]*+(?:sudo\s+){0,2}(?:npx\s+(?:-y\s+)?|bundle\s+exec\s+)?"
_PROGRAMS: list[tuple[Any, str]] = [
    (lazyre.compile(_AT + r"(?:mc|minio-client|mcli)\s+(?:rb\s" + _TO + r"--force|rm\s" + _TO + r"(?:-r\b|--recursive|--force))"), "empties or deletes a storage bucket"),
    (lazyre.compile(_AT + r"s3cmd\s+(?:rb\s|(?:del|rm)\s" + _TO + r"(?:-r\b|--recursive))"), "empties or deletes a storage bucket"),
    (lazyre.compile(_AT + r"(?:b2\s+(?:bucket\s+delete|delete-bucket)|aws\s+s3api\s+delete-bucket)\s"), "empties or deletes a storage bucket"),
    (lazyre.compile(_AT + r"rclone\s+(?:-\S+\s+){0,5}delete\s+[\w.-]{1,60}:[^\s/]{0,80}/?(?=\s|$)(?!" + _TO + r"--(?:include|filter|min-age|max-age|min-size|max-size))"),
     "empties or deletes a storage bucket"),
    (lazyre.compile(_AT + r"az\s+(?:storage\s+(?:container\s+delete|blob\s+delete-batch|share\s+delete|fs\s+delete)|keyvault\s+(?:delete|purge))\b"),
     "empties or deletes cloud storage or its keys"),
    (lazyre.compile(_AT + r"gcloud\s+(?:(?:alpha|beta)\s+)?(?:compute\s+instances|container\s+clusters|run\s+services|functions|redis\s+instances|"
                r"spanner\s+(?:instances|databases)|bigtable\s+(?:instances|clusters)|firestore\s+databases|pubsub\s+topics|dns\s+managed-zones|secrets)\s+delete\b"),
     "deletes a cloud server, database or service"),
    (lazyre.compile(_AT + r"gcloud\s+kms\s+keys\s+versions\s+destroy\b"), "deletes a cloud key: what it encrypted can't be read again"),
    (lazyre.compile(_AT + r"aws\s+(?:eks\s+delete-cluster|ecs\s+delete-(?:cluster|service)|ecr\s+delete-repository|lambda\s+delete-function|logs\s+delete-log-group|"
                r"sqs\s+(?:delete-queue|purge-queue)|sns\s+delete-topic|kinesis\s+delete-stream|elasticache\s+delete-(?:cache-cluster|replication-group)|"
                r"redshift\s+delete-cluster|opensearch\s+delete-domain|elbv2\s+delete-load-balancer|cloudfront\s+delete-distribution|iam\s+delete-(?:user|role)|"
                r"autoscaling\s+delete-auto-scaling-group|docdb\s+delete-db-cluster|neptune\s+delete-db-cluster)\b"), "deletes a cloud server, database or service"),
    (lazyre.compile(_AT + r"argocd\s+app\s+delete\b|" + _AT + r"flux\s+uninstall\b"), "deletes a deployed app with everything it made"),
    (lazyre.compile(_AT + r"kafka-topics(?:\.sh)?\s" + _TO + r"--delete\b|" + _AT + r"rabbitmqctl\s" + _TO + r"\b(?:reset|force_reset|delete_vhost|purge_queue)\b"),
     "deletes a message queue and what waits in it"),
    (lazyre.compile(_AT + r"influx\s+(?:delete|bucket\s+delete)\s|" + _AT + r"neo4j-admin\s+database\s+delete\b|" + _AT + r"mix\s+ecto\.(?:drop|reset)\b|"
                + _AT + r"dotnet\s+ef\s+database\s+drop\b"), "deletes a database"),
    (lazyre.compile(_AT + r"(?:rake|rails|bin/rails|bin/rake)\s+db:schema:load\b|" + _AT + r"mongorestore\s" + _TO + r"--drop\b|" + _AT + r"pg_restore\s" + _TO + r"(?:--clean|(?<=\s)-c)\b"),
     "replaces a database: what is in it now goes first"),
    (lazyre.compile(_AT + r"(?:glab\s+repo\s+(?:delete|archive)|gh\s+repo\s+archive|hub\s+delete|tea\s+repos?\s+(?:delete|rm))\b"), "deletes or closes a whole repository"),
    (lazyre.compile(_AT + r"(?:npm|pnpm|yarn\s+npm)\s+unpublish\b|" + _AT + r"(?:cargo|gem)\s+yank\b(?!" + _TO + r"--undo)"), "takes a published package away from everyone who uses it"),
    (lazyre.compile(_AT + r"gpg2?\s" + _TO + r"--delete-secret(?:-and-public)?-keys?\b|" + _AT + r"rm\s" + _TO + r"/\.ssh/id_[a-z0-9]+(?=[\s\"';&|)}]|$)"),
     "deletes a private key for good"),
    (lazyre.compile(_AT + r"brew\s+(?:uninstall|remove|rm)\s" + r"[^;|&\n]{0,60}?\$\(\s*brew\s+(?:list|leaves)|" + _AT + r"(?:apt|apt-get)\s" + _TO + r"\b(?:remove|purge)\s" + _TO + r"(?<=[\s'\"])\*(?=[\s'\";&|)}]|$)"),
     "uninstalls every program at once"),
    (lazyre.compile(_AT + r"(?:(?:[^\s;|&()]*/)?python[\d.]*\s+)?(?:\./)?manage\.py\s+reset_db\b|" + _AT + r"alembic\s" + _TO + r"\bdowngrade\s+base\b|"
                + _AT + r"knex\s+migrate:rollback\s" + _TO + r"--all\b|" + _AT + r"sequelize(?:-cli)?\s+db:migrate:undo:all\b|"
                + _AT + r"goose\s" + _TO + r"(?<=\s)reset\s*(?=$|[;|&\n])|" + _AT + r"dbmate\s" + _TO + r"(?<=\s)drop\b|"
                + _AT + r"migrate\s" + _TO + r"-(?:database|path|source)\b" + _TO + r"\sdrop\s" + _TO + r"-f\b|" + _AT + r"bench\s" + _TO + r"\bdrop-site\b|"
                + _AT + r"wp\s" + _TO + r"\b(?:db\s+(?:reset|drop)|site\s+empty)\s" + _TO + r"--yes\b|" + _AT + r"(?:[^\s;|&()]*/)?drush\s" + _TO + r"\bsql[-:]drop\b|"
                + _AT + r"(?:[^\s;|&()]*/)?magento\s+setup:uninstall\b"), "deletes a database"),
    (lazyre.compile(_AT + r"helmfile\s" + _TO + r"(?<=\s)destroy\b|" + _AT + r"sst\s+remove\b|" + _AT + r"kops\s+delete\s+cluster\b" + _TO + r"--yes\b|"
                + _AT + r"wrangler\s+delete\b|" + _AT + r"fly(?:ctl)?\s+(?:postgres|pg|mpg|redis|storage|extensions?)\s" + _TO + r"\bdestroy\b"), "deletes a deployed app with everything it made"),
    (lazyre.compile(_AT + r"gsutil\s+(?:-\S+\s+){0,4}rb\s"), "empties or deletes a storage bucket"),
    (lazyre.compile(_AT + r"podman\s+system\s+reset\b|" + _AT + r"multipass\s+(?:purge\b|delete\s" + _TO + r"(?:--purge|-p)\b)|" + _AT + r"vagrant\s+destroy\s" + _TO + r"(?:-f|--force)\b"),
     "deletes virtual machines or containers with what is in them"),
    (lazyre.compile(_AT + r"(?:orb|tart|limactl|utmctl|prlctl|incus|lxc)\s+(?:delete|destroy)\s+[^\s|;&]|" + _AT + r"VBoxManage\s+unregistervm\s" + _TO + r"--delete\b|"
                + _AT + r"virsh\s+undefine\s" + _TO + r"--remove-all-storage\b|" + _AT + r"(?:qm|pct)\s+destroy\s+\d", re.I),
     "deletes virtual machines or containers with what is in them"),
    (lazyre.compile(_AT + r"(?:op\s+(?:item|document|vault)\s+(?:delete|rm)|bw\s+delete\s+(?:item|folder|org-collection)|lpass\s+rm|"
                r"pass\s+(?:rm|remove|delete)\s+(?:-\w*r\w*|--recursive))\s"), "deletes saved passwords"),
    (lazyre.compile(_AT + r"(?:hf\s+repos?\s+delete|huggingface-cli\s+repo\s+delete)\s"), "deletes or closes a whole repository"),
    (lazyre.compile(_AT + r"rabbitmqadmin\s" + _TO + r"\b(?:purge|delete)\s+(?:queue|vhost|exchange)\b|" + _AT + r"nats\s" + _TO + r"\bstream\s+(?:rm|purge|delete)\s" + _TO + r"(?:-f|--force)\b"),
     "deletes a message queue and what waits in it"),
    (lazyre.compile(_AT + r"consul\s+kv\s+delete\s" + _TO + r"-recurse\b"), "deletes many settings at once"),
    (lazyre.compile(_AT + r"stripe\s" + _TO + r"\b(?:customers|products|subscriptions|payment_links)\s+(?:delete|cancel)\b|" + _AT + r"(?:auth0|okta|clerk)\s" + _TO + r"\busers?\s+(?:delete|rm|remove)\b|"
                + _AT + r"(?:php\s+)?(?:[^\s;|&()]*/)?occ\s+user:delete\b|" + _AT + r"twilio\s+(?:phone-numbers:(?:delete|remove)|api:core:incoming-phone-numbers:remove)\b"),
     "deletes a customer's or a user's account, or something you sell"),
    (lazyre.compile(_AT + r"sf(?:dx)?\s+data\s+delete\s+bulk\b|" + _AT + r"sfdx\s+force:data:bulk:delete\b"), "deletes many records at once"),
    (lazyre.compile(_AT + r"gh\s+release\s+delete\b" + _TO + r"(?:--yes|-y)\b|" + _AT + r"shopify\s+theme\s+delete\b" + _TO + r"(?:--force|-f)\b"), "takes something published away from everyone who uses it"),
]


# one of the names above, so that a command without any of them is looked at once
_PROGRAM = lazyre.compile(r"\b(?:mc|minio-client|mcli|s3cmd|b2|aws|rclone|az|gcloud|argocd|flux|kafka-topics|rabbitmqctl|influx|neo4j-admin|mix|dotnet|rake|rails|"
                          r"mongorestore|pg_restore|glab|gh|hub|tea|npm|pnpm|yarn|cargo|gem|gpg2?|brew|apt|apt-get|rm|"
                          r"manage\.py|alembic|knex|sequelize|sequelize-cli|goose|dbmate|migrate|bench|wp|drush|magento|helmfile|sst|kops|wrangler|gsutil|podman|fly|flyctl|"
                          r"multipass|vagrant|orb|tart|limactl|utmctl|prlctl|incus|lxc|vboxmanage|VBoxManage|virsh|qm|pct|op|bw|lpass|pass|hf|huggingface-cli|rabbitmqadmin|nats|consul|stripe|auth0|okta|clerk|occ|twilio|sf|sfdx|shopify)\b")


def by_cli(cmd: str) -> str:
    """The same for a cloud's own command line: `doctl compute droplet delete 1`, `wrangler d1 delete db`."""
    for m in _CMDLET.finditer(cmd):
        kind = _words(m[2])
        what = _one(kind[-1]) if kind else ""
        if what not in _BIG and len(kind) == 1:  # all in small letters: `remove-azresourcegroup`
            what = max((w for w in _BIG if what.endswith(w)), key=len, default="")
        if what in _BIG and "-whatif" not in m[3].lower():
            return f"deletes {_a(what)} for good (`Remove-{m[1]}{m[2]}`)"
    for m in _WINDOWS_CMDLET.finditer(cmd):
        if "-whatif" not in m["rest"].lower():
            what = next((w for w, rx in _WINDOWS_THINGS if rx.search(m["c"])), "user")
            return f"deletes {_a(what)} for good (`{m['c']}`)"
    if _EVERY_APP.search(cmd):
        return "uninstalls every program at once"
    if "--factory-reset" in cmd and "docker-desktop" in cmd:
        return "deletes virtual machines or containers with what is in them"
    for m in _CLOUD_CLI.finditer(cmd):
        rest = m["rest"].split()
        plain = []
        for w in rest:
            if w.startswith("-"):
                break
            plain.append(w)
        if "--dry-run" in rest or "--help" in rest or "-h" in rest or not plain:
            continue
        words = [w for p in plain[:5] for w in _words(p)]
        at = next((i for i, w in enumerate(words) if w in _VERBS - {"clear", "reset", "remove", "empty"}), None)
        if at is None or words[0] in _LOOKS or "help" in words:
            continue
        near = {_one(w) for w in words[max(0, at - 1):at] + words[at + 1:at + 2]}
        if near & (_BIG - {"snapshot"}):
            what = sorted(near & _BIG)[0]
            return f"deletes {_a(what)} for good (`{m['cli']}`)"
    if "--dry-run" in cmd or "--help" in cmd or not _PROGRAM.search(cmd):
        return ""
    return next((why for rx, why in _PROGRAMS if rx.search(cmd)), "")


_DELETE_CALL = lazyre.compile(r"(?:-X\s*|--request[= ]\s*|--method[= ]\s*)['\"]?DELETE\b", re.I)
_API = lazyre.compile(r"https?://(?:api\.(?:github|digitalocean|cloudflare|heroku|vercel|supabase|netlify|render|linode|vultr|machines|railway|clerk|stripe|"
                  r"pinecone|cloudinary|mongodb)\.(?:com|io|dev)|gitlab\.com/api|console\.neon\.tech/api|cloud\.mongodb\.com/api|api\.hetzner\.cloud|api\.fly\.io|"
                  r"management\.azure\.com|[\w-]{1,40}\.googleapis\.com|api\.netlify\.com/api)(?P<path>/[^\s'\"?#]{1,300})", re.I)


def by_url(cmd: str) -> str:
    """`curl -X DELETE https://api.github.com/repos/me/shop`: the last thing the address names is what goes."""
    if not _DELETE_CALL.search(cmd):
        return ""
    for m in _API.finditer(cmd):
        parts = [p for p in m["path"].split("/") if p]
        if parts[:1] == ["repos"]:
            what = "repo" if len(parts) == 3 else ""
        else:
            last = _words(parts[-2]) if len(parts) > 1 else []
            what = _one(last[-1]) if last else ""
            what = {"resourcegroup": "group", "d1": "database"}.get(what, what)
        if what in _BIG - {"table", "collection", "domain", "snapshot", "group", "account", "service"} or what in ("service", "account") and len(parts) < 5:
            return f"deletes {_a(what)} for good with a call to its API"
    return ""


_PUBLIC_VERB = lazyre.compile(r"(?:^|_)(?:update|create|set|edit|change|patch|share|make|add|put|modify)_")
_SHARED = lazyre.compile(r"repo|bucket|project|document|doc|file|folder|drive|permission|visibility|sharing|access|acl|dataset|notebook|model|space")


def opens_up(name: str, args: Any) -> str:
    """A repository, bucket or file made public through a connector (X12), as `gh repo edit --visibility public` is."""
    if not isinstance(args, dict):
        return ""
    words = "_".join(_words(re.split(r"__|[./:]", name or "")[-1]))
    if not _PUBLIC_VERB.search(words + "_") or not _SHARED.search(words):
        return ""
    low = {str(k).lower().replace("-", "_"): v for k, v in args.items()}
    public = (any(str(low.get(k, "")).lower() in ("public", "public_read", "public-read", "public-read-write", "anyone", "everyone", "world")
                  for k in ("visibility", "acl", "access", "sharing", "type", "scope", "privacy"))
              or low.get("private") is False and "repo" in words or low.get("public") is True or low.get("is_public") is True)
    return f"makes something public with the `{name}` tool" if public else ""
