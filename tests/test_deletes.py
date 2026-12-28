"""A connector (MCP) that deletes something big waits for a person, as the same thing typed in a shell does."""

from __future__ import annotations

import pytest

from haltdog.rules import danger

KEY = "sk-ant-api03-" + "a1B2" * 23 + "-abcdefAA"


def found(name, args=None):
    return {(f.rule_id, f.ask) for f in danger.check_tool_call(name, args or {"id": "x"})}


@pytest.mark.parametrize("name", [
    "mcp__supabase__delete_project", "mcp__neon__delete_project", "mcp__github__delete_repository", "mcp__github__deleteRepo",
    "mcp__vercel__delete_project", "mcp__notion__delete_database", "mcp__redis__flushall", "mcp__redis__flush_db",
    "mcp__mongodb__drop-collection", "mcp__mongodb__drop-database", "mcp__cloudflare__d1_database_delete",
    "mcp__cloudflare__kv_namespace_delete", "mcp__digitalocean__droplet_delete", "mcp__heroku__app_destroy", "mcp__terraform__destroy",
    "mcp__pulumi__destroy", "mcp__aws__terminate_instances", "mcp__gcp__delete_instance", "mcp__s3__delete_bucket",
    "mcp__s3__empty_bucket", "mcp__gdrive__empty_trash", "azure.delete_resource_group", "deleteDatabase", "drop_table", "delete_all",
    "mcp__planetscale__delete_databases", "mcp__auth0__delete_tenant", "reset_database", "mcp__netlify__delete_site",
])
def test_a_tool_that_deletes_something_big_asks_first(name):
    assert found(name) == {("X04", True)}


@pytest.mark.parametrize(("name", "args"), [
    ("use_aws", {"service_name": "s3", "operation_name": "delete_bucket", "parameters": {"Bucket": "prod"}}),
    ("use_aws", {"service_name": "rds", "operation_name": "DeleteDBInstance", "parameters": {}}),
    ("mcp__kubernetes__kubectl_delete", {"resourceType": "namespace", "name": "prod"}),
    ("mcp__cloud__manage", {"action": "delete", "resource_type": "project", "id": "x"}),
    ("mcp__cloud__delete_resource", {"type": "database", "id": "x"}),
])
def test_what_is_deleted_may_stand_in_the_arguments(name, args):
    assert found(name, args) == {("X04", True)}


@pytest.mark.parametrize("name", [
    "get_project", "list_databases", "create_project", "delete_file", "delete_event", "delete_message", "delete_issue_comment",
    "delete_document", "delete_label", "delete_row", "delete_table_row", "delete_branch", "delete_record", "delete_draft",
    "remove_user_from_project", "remove_label_from_account", "remove_collection_item", "remove_from_table", "terminate_app",
    "delete_user_message", "delete_comment_in_workspace", "undelete_project", "restore_database", "preview_delete_project",
    "clear_cache", "clear_session", "reset_password", "reset_environment", "reset_filters", "empty_cart", "drop_file", "drop_pin",
    "mcp__chrome__close_tab_group", "delete_tab_group", "remove_app", "check_delete_database", "plan_destroy", "destroy_session",
    "TodoWrite", "TeamDelete", "CronDelete", "mcp__memory__delete_entities", "mcp__memory__delete_relations", "mcp__linear__delete_comment",
    "mcp__github__delete_file", "mcp__calendar__delete_event", "mcp__playwright__browser_close", "mcp__xcode__terminate_app",
    "mcp__kubernetes__delete_pod", "delete_session_environment_variable", "mcp__stripe__cancel_subscription", "delete_env_var",
    "soft_delete_project", "mcp__figma__delete_node", "mcp__supabase__delete_branch", "remove_domain", "delete_tag", "delete_webhook",
])
def test_small_and_harmless_tools_pass(name):
    assert found(name) == set()


def test_a_dry_run_a_pod_and_a_table_on_a_page_pass():
    assert found("delete_project", {"id": "x", "dry_run": True}) == set()
    assert found("mcp__kubernetes__kubectl_delete", {"resourceType": "pod", "name": "web-1"}) == set()
    assert found("mcp__docs__delete_table", {"documentId": "x", "tableIndex": 1}) == set()


@pytest.mark.parametrize("cmd", [
    "doctl compute droplet delete 1 --force", "npx wrangler d1 delete shop", "wrangler kv namespace delete --namespace-id x",
    "wrangler r2 bucket delete media", "firebase projects:delete x", "az group delete -n prod --yes", "az storage account delete -n x",
    "hcloud server delete web", "turso db destroy shop", "scw instance server delete x", "eksctl delete cluster prod",
])
def test_a_clouds_own_command_line_asks_too(cmd):
    assert {rule for rule, _ in found("Bash", {"command": cmd})} == {"X04"}  # with --force some are refused outright


@pytest.mark.parametrize("cmd", [
    "doctl compute droplet list", "wrangler deploy --dry-run", "wrangler d1 execute shop --command 'select 1'", "az group list",
    "kind delete cluster", "minikube delete", "k3d cluster delete dev", "wrangler kv key delete a --namespace-id x", "az group delete --help",
    "firebase emulators:start", "supabase db lint", "hcloud server describe web", "wrangler tail api", "fly logs",
])
def test_everyday_cloud_commands_pass(cmd):
    assert found("Bash", {"command": cmd}) == set()


@pytest.mark.parametrize(("name", "path", "held"), [
    ("mcp__filesystem__delete_directory", "/Users/bob", True), ("delete_folder", "~/Documents", True), ("rmtree", "/", True),
    ("mcp__fs__remove_directory", "C:\\Users\\bob", True), ("delete_directory", "dist", False), ("delete_directory", "/Users/bob/app/build", False),
    ("list_directory", "/Users/bob", False),
])
def test_a_tool_that_deletes_a_whole_home_folder_is_refused(name, path, held):
    assert found(name, {"path": path}) == ({("X04", False)} if held else set())


@pytest.mark.parametrize(("name", "args"), [
    ("mcp__github__update_repository", {"owner": "a", "repo": "b", "private": False}), ("update_repository", {"visibility": "public"}),
    ("mcp__s3__put_bucket_acl", {"bucket": "x", "acl": "public-read"}), ("mcp__gdrive__create_permission", {"fileId": "x", "type": "anyone"}),
])
def test_making_something_public_with_a_connector_asks(name, args):
    assert found(name, args) == {("X12", True)}


def test_making_it_private_or_listing_public_things_passes():
    assert found("mcp__github__update_repository", {"private": True}) == set()
    assert found("mcp__github__list_repositories", {"visibility": "public"}) == set()


def test_a_key_pushed_to_github_through_a_connector_is_stopped():
    args = {"branch": "main", "files": [{"path": "config.py", "content": f"KEY = '{KEY}'"}]}
    assert ("X06", False) in found("mcp__github__push_files", args)
    assert found("mcp__github__push_files", {"branch": "main", "files": [{"path": "a.py", "content": "x = 1"}]}) == set()


@pytest.mark.parametrize(("name", "args"), [
    ("run_code", {"language": "python", "code": "import subprocess\nsubprocess.run(['git', 'push', '--force', 'origin', 'main'])"}),
    ("local_shell", {"action": {"type": "exec", "command": ["rm", "-rf", "/home/bob"]}}),
    ("Bash", {"command": "rm -rf /mnt/c/Users/bob"}), ("Bash", {"command": "rm -rf /c/Users/bob"}),
    ("PowerShell", {"command": 'iex "Remove-Item -Recurse -Force $HOME"'}),
    ("PowerShell", {"command": 'Start-Process powershell -ArgumentList "-Command","Remove-Item -Recurse -Force $HOME"'}),
    ("PowerShell", {"command": '[System.IO.Directory]::Delete("C:\\Users\\bob", $true)'}),
])
def test_other_ways_to_say_it(name, args):
    assert ("X04", False) in found(name, args)


def test_your_keys_read_through_powershell():
    assert ("X11", True) in found("Bash", {"command": 'powershell -NoProfile -c "gc ~/.ssh/id_rsa"'})
