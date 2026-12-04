// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import { create, fromBinary, toBinary, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { fromBase64Url, toBase64Url } from "./bytes.ts";
import { isServiceType } from "./discovery.ts";
import { BASELINE_DATALOG } from "./gen/datalog.ts";
import { TaskAuthorizationRuleSchema, type TaskAuthorizationRule, type TaskRule } from "./gen/agentmesh_pb.ts";

const TAR_BLOCK_SOURCE_RE = new RegExp(BASELINE_DATALOG.tar_block_source_pattern);
const HTTP_METHOD_RE = new RegExp(BASELINE_DATALOG.http_method_syntax);
const DNS_NAME_RE = /^(?:(?:\*\.)?[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?(?:\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*(?:\.\*)?|\*)$/;
const TEXT_ENCODER = new TextEncoder();

function utf8Length(s: string): number {
  return TEXT_ENCODER.encode(s).length;
}

function isPrintableASCII(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

function hasASCIIControl(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function hasEncodedPathTraversal(p: string): boolean {
  for (let i = 0; i < p.length; i++) {
    const code = p.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || p[i] === "\\" || p[i] === '"') {
      return true;
    }
    if (p[i] === "%" && i + 2 < p.length) {
      const hex = p.slice(i + 1, i + 3).toLowerCase();
      if (hex === "2e" || hex === "2f" || hex === "5c" || hex === "00") {
        return true;
      }
    }
  }
  return false;
}

function countChar(s: string, ch: string): number {
  let count = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === ch) {
      count++;
    }
  }
  return count;
}

export function validateServicePattern(s: string): void {
  if (s === "") {
    throw new Error("allowed_services entry cannot be empty");
  }
  if (utf8Length(s) > BASELINE_DATALOG.max_tar_name_length) {
    throw new Error(`allowed_services entry "${s}" exceeds max length ${BASELINE_DATALOG.max_tar_name_length}`);
  }
  if (s === "*") {
    return;
  }
  const idx = s.indexOf("://");
  if (idx <= 0) {
    throw new Error(`invalid service format: ${s}`);
  }
  const serviceType = s.slice(0, idx);
  const target = s.slice(idx + 3);
  if (!isServiceType(serviceType) && serviceType !== "http" && serviceType !== "system") {
    throw new Error(`invalid service type "${serviceType}" in ${s}`);
  }
  if (target === "" || target.includes("/") || target.includes("?") || target.includes("#") || target.includes("@") || countChar(target, "*") > 1) {
    throw new Error(`invalid service target "${target}" in ${s}`);
  }
  if (target !== "*" && !DNS_NAME_RE.test(target)) {
    throw new Error(`invalid service format "${s}": "${target}" is not a valid DNS name`);
  }
  if (serviceType === "egress" && target !== target.toLowerCase()) {
    throw new Error(`invalid egress service "${s}": hostname must be lowercase`);
  }
  if (target.includes("*") && target !== "*") {
    const validSuffix = target.startsWith("*.") && !target.endsWith(".*") && target.slice(2).length > 0;
    const validPrefix = target.endsWith(".*") && !target.startsWith("*.") && target.slice(0, -2).length > 0;
    if (!validSuffix && !validPrefix) {
      throw new Error(`wildcard in "${s}" must be '*', '*.<suffix>' or '<prefix>.*'`);
    }
  }
}

export function validateHTTPGrantPath(p: string): void {
  if (utf8Length(p) > BASELINE_DATALOG.max_tar_name_length) {
    throw new Error(`path ${JSON.stringify(p)} exceeds max length ${BASELINE_DATALOG.max_tar_name_length}`);
  }
  if (!p.startsWith("/")) {
    throw new Error(`path ${JSON.stringify(p)} must start with '/'`);
  }
  if (p.includes("?") || p.includes("#")) {
    throw new Error(`path ${JSON.stringify(p)} must not contain '?' or '#'`);
  }
  if (hasEncodedPathTraversal(p)) {
    throw new Error(`path ${JSON.stringify(p)} must not contain encoded traversal sequences or control characters`);
  }
  const stars = countChar(p, "*");
  if (stars > 1 || (stars === 1 && !p.endsWith("*"))) {
    throw new Error(`path ${JSON.stringify(p)}: '*' is only valid once, at the end`);
  }
  for (const seg of p.replace(/\*$/, "").split("/")) {
    if (seg === "." || seg === "..") {
      throw new Error(`path ${JSON.stringify(p)} must not contain '.' or '..' segments`);
    }
  }
}

function validateTARStringList(fieldName: string, values: string[], checkElem: (v: string) => void): void {
  if (values.length > BASELINE_DATALOG.max_entries_per_tar_list) {
    throw new Error(`TaskRule.${fieldName} has ${values.length} entries; maximum is ${BASELINE_DATALOG.max_entries_per_tar_list}`);
  }
  for (const [i, val] of values.entries()) {
    try {
      checkElem(val);
    } catch (err) {
      throw new Error(`TaskRule.${fieldName}[${i}]: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

export function validateTaskRule(r: TaskRule): void {
  if (utf8Length(r.description) > BASELINE_DATALOG.max_tar_description_length) {
    throw new Error(`TaskRule.description exceeds ${BASELINE_DATALOG.max_tar_description_length} bytes`);
  }
  if (hasASCIIControl(r.description)) {
    throw new Error("TaskRule.description must not contain control characters");
  }
  if (r.allowedServices.length === 0) {
    throw new Error("TaskRule.allowed_services must not be empty");
  }
  validateTARStringList("allowed_services", r.allowedServices, validateServicePattern);
  validateTARStringList("allowed_resources", r.allowedResources, (res) => {
    if (res === "") {
      throw new Error("resource must not be empty");
    }
    if (utf8Length(res) > BASELINE_DATALOG.max_tar_resource_length) {
      throw new Error(`resource exceeds ${BASELINE_DATALOG.max_tar_resource_length} bytes`);
    }
    if (hasASCIIControl(res)) {
      throw new Error("resource must not contain control characters");
    }
  });
  if (r.operation !== undefined) {
    const op = r.operation;
    validateTARStringList("operation.allowed_tools", op.allowedTools, (tool) => {
      if (
        tool === "" ||
        utf8Length(tool) > BASELINE_DATALOG.max_tar_name_length ||
        /[/\?# \t\r\n]/.test(tool) ||
        !isPrintableASCII(tool)
      ) {
        throw new Error(`invalid tool name ${JSON.stringify(tool)} in allowed_tools`);
      }
    });
    validateTARStringList("operation.allowed_methods", op.allowedMethods, (m) => {
      if (!HTTP_METHOD_RE.test(m)) {
        throw new Error(`invalid HTTP method ${JSON.stringify(m)}`);
      }
    });
    validateTARStringList("operation.allowed_paths", op.allowedPaths, validateHTTPGrantPath);
    validateTARStringList("operation.allowed_permissions", op.allowedPermissions, (perm) => {
      if (
        perm === "" ||
        utf8Length(perm) > BASELINE_DATALOG.max_tar_name_length ||
        /[ \t\r\n]/.test(perm) ||
        !isPrintableASCII(perm)
      ) {
        throw new Error(`invalid permission ${JSON.stringify(perm)} in allowed_permissions`);
      }
    });
  }
}

export function validateTaskAuthorizationRule(rule: TaskAuthorizationRule, requireNonEmptyRules: boolean): void {
  if (utf8Length(rule.name) > BASELINE_DATALOG.max_tar_name_length) {
    throw new Error(`TaskAuthorizationRule.name exceeds ${BASELINE_DATALOG.max_tar_name_length} bytes`);
  }
  if (!isPrintableASCII(rule.name)) {
    throw new Error("TaskAuthorizationRule.name must contain only printable ASCII characters");
  }
  if (utf8Length(rule.displayName) > BASELINE_DATALOG.max_tar_description_length) {
    throw new Error(`TaskAuthorizationRule.display_name exceeds ${BASELINE_DATALOG.max_tar_description_length} bytes`);
  }
  if (hasASCIIControl(rule.displayName)) {
    throw new Error("TaskAuthorizationRule.display_name must not contain control characters");
  }
  if (rule.expireTime !== undefined) {
    const { seconds, nanos } = rule.expireTime;
    if (nanos < 0 || nanos >= 1_000_000_000) {
      throw new Error("TaskAuthorizationRule.expire_time has invalid nanos");
    }
    if (seconds <= 0n || seconds > 253402300799n) {
      throw new Error("TaskAuthorizationRule.expire_time must be after the Unix epoch");
    }
  }
  if (requireNonEmptyRules && rule.rules.length === 0) {
    throw new Error("TaskAuthorizationRule.rules must not be empty");
  }
  if (rule.rules.length > BASELINE_DATALOG.max_rules_per_tar) {
    throw new Error(`TaskAuthorizationRule.rules has ${rule.rules.length} entries; maximum is ${BASELINE_DATALOG.max_rules_per_tar}`);
  }
  for (const [i, r] of rule.rules.entries()) {
    try {
      validateTaskRule(r);
    } catch (err) {
      throw new Error(`TaskAuthorizationRule.rules[${i}]: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

function hasUnknownWireFields(rule: TaskAuthorizationRule): boolean {
  const unknownOf = (msg: unknown): boolean => {
    if (typeof msg !== "object" || msg === null) {
      return false;
    }
    const unk = (msg as { $unknown?: unknown[] }).$unknown;
    return Array.isArray(unk) && unk.length > 0;
  };
  if (unknownOf(rule) || unknownOf(rule.expireTime)) {
    return true;
  }
  for (const r of rule.rules) {
    if (unknownOf(r) || unknownOf(r.operation)) {
      return true;
    }
  }
  return false;
}

export function encodeTARBlockPayload(ruleInput: MessageInitShape<typeof TaskAuthorizationRuleSchema>): string {
  const rule = create(TaskAuthorizationRuleSchema, ruleInput);
  validateTaskAuthorizationRule(rule, true);
  const raw = toBinary(TaskAuthorizationRuleSchema, rule);
  if (raw.length > BASELINE_DATALOG.max_tar_bytes) {
    throw new Error(`TaskAuthorizationRule serialized size ${raw.length} exceeds ${BASELINE_DATALOG.max_tar_bytes} bytes`);
  }
  return toBase64Url(raw);
}

export function encodeTARBlockFact(ruleInput: MessageInitShape<typeof TaskAuthorizationRuleSchema>): string {
  const b64 = encodeTARBlockPayload(ruleInput);
  return `${BASELINE_DATALOG.fact_tar_block}(${JSON.stringify(b64)})`;
}

export function decodeTARBlockPayload(b64Payload: string): TaskAuthorizationRule {
  if (b64Payload === "") {
    throw new Error("empty tar_block payload");
  }
  let raw: Uint8Array;
  try {
    raw = fromBase64Url(b64Payload);
  } catch (err) {
    throw new Error(`invalid base64url in tar_block: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (toBase64Url(raw) !== b64Payload) {
    throw new Error("non-canonical base64url in tar_block");
  }
  if (raw.length === 0 || raw.length > BASELINE_DATALOG.max_tar_bytes) {
    throw new Error(`tar_block decoded payload size ${raw.length} out of bounds [1, ${BASELINE_DATALOG.max_tar_bytes}]`);
  }
  let rule: TaskAuthorizationRule;
  try {
    rule = fromBinary(TaskAuthorizationRuleSchema, raw);
  } catch (err) {
    throw new Error(`invalid TaskAuthorizationRule protobuf in tar_block: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (hasUnknownWireFields(rule)) {
    throw new Error("TaskAuthorizationRule in tar_block contains unknown protobuf wire fields");
  }
  validateTaskAuthorizationRule(rule, false);
  return rule;
}

export function parseTARBlockSource(blockSource: string): TaskAuthorizationRule {
  const m = TAR_BLOCK_SOURCE_RE.exec(blockSource.trim());
  if (!m || m[1] === undefined) {
    throw new Error(`non-authority block does not match single tar_block("<base64url>") grammar`);
  }
  return decodeTARBlockPayload(m[1]);
}

export function effectiveTARExpiration(authorityExpiration: Date, rules: TaskAuthorizationRule[]): Date {
  let effective = authorityExpiration;
  for (const r of rules) {
    if (r.expireTime !== undefined) {
      const exp = timestampDate(r.expireTime);
      if (exp.getTime() < effective.getTime()) {
        effective = exp;
      }
    }
  }
  return effective;
}
