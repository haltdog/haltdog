"use strict";
// Haltdog for the Vercel AI SDK (and any client that takes a base URL). G1.
//
//   import { createOpenAI } from "@ai-sdk/openai";
//   import { haltdogBaseURL } from "haltdog/ai-sdk";
//   const openai = createOpenAI({ baseURL: haltdogBaseURL("openai", { agent: "Support bot", project: "acme" }) });
//
//   import { createAnthropic } from "@ai-sdk/anthropic";
//   const anthropic = createAnthropic({ baseURL: haltdogBaseURL("anthropic", { agent: "Support bot" }) });
//
// Every model call then goes through Haltdog: budgets, loops, the kill switch, and the check on each tool call
// the model asks for, before your tools ever see it. The agent and its client project are in the address, so no
// headers are needed. Haltdog's address comes from `url`, else HALTDOG_URL, else http://127.0.0.1:8787.
// This file only builds addresses: it sends nothing and needs no running Haltdog to load.

const DEFAULT_URL = "http://127.0.0.1:8787";
// the path each provider's SDK expects after the host (the Python package says the same)
const ROUTES = { openai: "/openai/v1", anthropic: "/anthropic" };

function segment(text, what) {
  const clean = String(text).replace(/[\\/]/g, "-").trim(); // the server reads the address already decoded
  if (!clean) throw new Error(`haltdog: the ${what} name is empty`);
  return encodeURIComponent(clean.slice(0, 100));
}

function haltdogURL(url) {
  const env = typeof process !== "undefined" && process.env ? process.env.HALTDOG_URL : undefined;
  return String(url || env || DEFAULT_URL).replace(/\/+$/, "");
}

function haltdogBaseURL(provider = "openai", { agent, project, url } = {}) {
  let path = "";
  if (agent) {
    path = `/as/${segment(agent, "agent")}`;
    if (project) path += `/project/${segment(project, "project")}`;
  } else if (project) {
    throw new Error("haltdog: name the agent too; the project comes after the agent in the address " +
      "(or send the x-haltdog-project header from haltdogHeaders())");
  }
  return haltdogURL(url) + path + (ROUTES[provider] || `/${String(provider).replace(/^\/+|\/+$/g, "")}`);
}

function haltdogHeaders({ agent, project, task, user } = {}) {
  const out = {};
  for (const [k, v] of Object.entries({ agent, project, task, user })) {
    if (v) out[`x-haltdog-${k}`] = String(v).slice(0, 100);
  }
  return out;
}

module.exports = { haltdogBaseURL, haltdogHeaders, haltdogURL, ROUTES, DEFAULT_URL };
