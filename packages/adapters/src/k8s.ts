/**
 * Kubernetes / kubectl execution-sink enforcement.
 *
 * No Kubernetes package import is required. CXP sits at the HTTP choke point
 * (a `request` function, a `fetch` implementation, or a generated
 * `@kubernetes/client-node` API object) and evaluates a deterministic
 * `verb/group/resource/namespace` operation before any call can mutate cluster
 * state. Denied calls throw `CxpAdapterDeniedError` and never reach the API
 * server.
 *
 * Scope mapping reuses existing CXP capability-scope primitives so monotonic
 * sub-agent delegation is enforced by the gate itself:
 *   - `allowed_tools`   → verb gate (`k8s.get`, `k8s.list`, `k8s.delete`, …)
 *   - `allowed_envs`    → namespace gate (`prod`, `payments`, or `cluster`)
 *   - `arg_constraints` → resource/group/name predicates over the call args
 */
import type { ExecutionMandate, GateEvaluationResult } from "../../gate/src/index.ts";
import {
  assertKnownAdapterOptions,
  buildMcpToolCallPayload,
  createAdapterGate,
  CxpAdapterDeniedError,
  isDenied,
  type AdapterGateContext,
  type AdapterGateOptions,
} from "./internal.ts";

export type K8sVerb =
  | "get"
  | "list"
  | "watch"
  | "create"
  | "update"
  | "patch"
  | "delete"
  | "deletecollection"
  | "exec"
  | "attach"
  | "portforward";

export interface K8sOperation {
  readonly verb: K8sVerb;
  /** API group; empty string for core (`v1`). */
  readonly group: string;
  /** Plural resource name, e.g. `deployments`, `secrets`, `pods`. */
  readonly resource: string;
  /** `""` for cluster-scoped, `"*"` for all namespaces. */
  readonly namespace: string;
  readonly name: string;
  readonly subresource?: string;
}

export interface K8sRequestLike {
  readonly method?: string;
  readonly httpMethod?: string;
  readonly path?: string;
  readonly url?: string;
  readonly body?: unknown;
  readonly [key: string]: unknown;
}

/** Canonical determinism key for a Kubernetes operation. */
export function k8sResourceKey(
  operation: Pick<K8sOperation, "verb" | "group" | "resource" | "namespace">
): string {
  return `${operation.verb}/${operation.group}/${operation.resource}/${operation.namespace}`;
}

const CLUSTER_SCOPED_RESOURCES = new Set<string>([
  "namespaces",
  "nodes",
  "persistentvolumes",
  "clusterroles",
  "clusterrolebindings",
  "storageclasses",
  "customresourcedefinitions",
  "priorityclasses",
  "runtimeclasses",
  "mutatingwebhookconfigurations",
  "validatingwebhookconfigurations",
  "apiservices",
  "certificatesigningrequests",
  "flowschemas",
  "prioritylevelconfigurations",
]);

interface SplitPath {
  readonly segments: readonly string[];
  readonly query: string;
}

function splitPath(rawPath: string): SplitPath | undefined {
  let path = rawPath;
  try {
    if (/^https?:\/\//i.test(path)) path = new URL(path).pathname;
  } catch {
    return undefined;
  }
  const hashIndex = path.indexOf("#");
  if (hashIndex >= 0) path = path.slice(0, hashIndex);
  const queryIndex = path.indexOf("?");
  const query = queryIndex >= 0 ? path.slice(queryIndex + 1) : "";
  if (queryIndex >= 0) path = path.slice(0, queryIndex);
  const segments = path.split("/").filter((segment) => segment.length > 0);
  return { segments, query };
}

function isWatchQuery(query: string): boolean {
  return /(?:^|&)watch=(?:true|1)(?:&|$)/i.test(query);
}

/** Parses a Kubernetes REST path + HTTP method into a canonical operation. */
export function parseKubernetesRequest(input: K8sRequestLike): K8sOperation | undefined {
  const raw = input.path ?? input.url;
  if (typeof raw !== "string" || raw.length === 0) return undefined;
  const split = splitPath(raw);
  if (!split) return undefined;
  const { segments, query } = split;

  let group: string;
  let rest: readonly string[];
  if (segments[0] === "api") {
    group = "";
    rest = segments.slice(2);
  } else if (segments[0] === "apis") {
    group = segments[1] ?? "";
    rest = segments.slice(3);
  } else {
    return undefined;
  }

  let namespace = "";
  let resource: string;
  let name = "";
  let subresource = "";

  if (rest[0] === "namespaces") {
    if (rest.length === 1) {
      resource = "namespaces";
    } else if (rest.length === 2) {
      resource = "namespaces";
      name = rest[1]!;
    } else {
      namespace = rest[1]!;
      resource = rest[2]!;
      name = rest[3] ?? "";
      subresource = rest[4] ?? "";
    }
  } else {
    resource = rest[0] ?? "";
    name = rest[1] ?? "";
    subresource = rest[2] ?? "";
    if (resource.length > 0 && !CLUSTER_SCOPED_RESOURCES.has(resource)) namespace = "*";
  }
  if (resource.length === 0) return undefined;

  const method = (input.method ?? input.httpMethod ?? "GET").toUpperCase();
  let verb: K8sVerb;
  if (subresource === "exec") verb = "exec";
  else if (subresource === "attach") verb = "attach";
  else if (subresource === "portforward") verb = "portforward";
  else if (method === "GET" || method === "HEAD") {
    if (isWatchQuery(query)) verb = "watch";
    else verb = name.length > 0 ? "get" : "list";
  } else if (method === "POST") verb = "create";
  else if (method === "PUT") verb = "update";
  else if (method === "PATCH") verb = "patch";
  else if (method === "DELETE") verb = name.length > 0 ? "delete" : "deletecollection";
  else return undefined;

  return {
    verb,
    group,
    resource,
    namespace,
    name,
    ...(subresource.length > 0 ? { subresource } : {}),
  };
}

/** Deterministic JSON-RPC id so detached mandates bind a stable payload. */
export const CXP_K8S_CALL_RPC_ID = "cxp_k8s_call";

function k8sEnv(namespace: string): string {
  return namespace.length > 0 ? namespace : "cluster";
}

export function buildKubernetesPayload(
  operation: K8sOperation,
  requestBody: unknown
): Record<string, unknown> {
  const tool = `k8s.${operation.verb}`;
  const args: Record<string, unknown> = {
    verb: operation.verb,
    group: operation.group,
    resource: operation.resource,
    namespace: operation.namespace,
    name: operation.name,
    env: k8sEnv(operation.namespace),
  };
  if (operation.subresource !== undefined) args.subresource = operation.subresource;
  if (requestBody !== undefined) args.request = requestBody;
  return buildMcpToolCallPayload(tool, args, { rpcId: CXP_K8S_CALL_RPC_ID });
}

/**
 * Evaluates a parsed Kubernetes operation through a CXP gate. Returns the gate
 * result (ALLOW or DENY) without throwing; callers decide how to fail closed.
 */
export async function evaluateKubernetesOperation(
  operation: K8sOperation,
  gate: AdapterGateContext,
  requestBody?: unknown,
  incomingMandate?: ExecutionMandate
): Promise<GateEvaluationResult> {
  return gate.evaluate(buildKubernetesPayload(operation, requestBody), incomingMandate);
}

export interface K8sAdapterOptions extends AdapterGateOptions {
  /** Override operation parsing (e.g. a custom proxy or non-standard API). */
  readonly operationResolver?: (config: K8sRequestLike) => K8sOperation | undefined;
  /**
   * Resolve a detached CXP mandate for this request (e.g. from
   * `X-CXP-Mandate-SHA256`). When omitted the adapter mints a mandate from the
   * configured agent key.
   */
  readonly resolveMandate?: (
    request: K8sRequestLike,
    operation: K8sOperation
  ) => ExecutionMandate | undefined | Promise<ExecutionMandate | undefined>;
}

/**
 * Wraps a Kubernetes HTTP `request(config)` function. The operation is derived
 * from the request path/method and evaluated before the original request can
 * run. Denied calls throw `CxpAdapterDeniedError`.
 */
export function wrapKubernetesRequest<TConfig extends K8sRequestLike, TResult>(
  request: (config: TConfig) => TResult | Promise<TResult>,
  options: K8sAdapterOptions,
  existingGate?: AdapterGateContext
): (config: TConfig) => Promise<TResult> {
  const { operationResolver, resolveMandate, ...gateOptions } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const gate = existingGate ?? createAdapterGate(gateOptions);
  return async (config: TConfig): Promise<TResult> => {
    let operation: K8sOperation | undefined;
    try {
      operation = operationResolver
        ? operationResolver(config)
        : parseKubernetesRequest(config);
    } catch {
      const rejected = await gate.evaluateRejected(
        { tool: "k8s.unknown", request: config },
        "adapter_extract_failed"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (!operation) {
      const rejected = await gate.evaluateRejected(
        { tool: "k8s.unknown", request: config },
        "unknown_k8s_operation"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    const payload = buildKubernetesPayload(operation, config.body);
    const hasResolver = resolveMandate !== undefined;
    let mandate: ExecutionMandate | undefined;
    if (hasResolver) {
      try {
        mandate = await resolveMandate!(config, operation);
      } catch {
        const rejected = await gate.evaluateRejected(payload, "mandate_resolve_failed");
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    const result =
      hasResolver && mandate == null
        ? await gate.evaluateMissingMandate(payload)
        : await gate.evaluate(payload, mandate);
    if (isDenied(result)) throw new CxpAdapterDeniedError(result);
    return request(config);
  };
}

/**
 * Wraps a fetch-like `(input, init)` implementation so Kubernetes API traffic
 * is gated before it leaves the process. Accepts a URL/path string or a
 * Request-like object.
 */
export function wrapKubernetesFetch<TResult>(
  fetchFn: (
    input: string | URL | K8sRequestLike,
    init?: K8sRequestLike
  ) => TResult | Promise<TResult>,
  options: K8sAdapterOptions,
  existingGate?: AdapterGateContext
): (input: string | URL | K8sRequestLike, init?: K8sRequestLike) => Promise<TResult> {
  const { operationResolver, resolveMandate, ...gateOptions } = options;
  assertKnownAdapterOptions(gateOptions as unknown as Record<string, unknown>);
  const gate = existingGate ?? createAdapterGate(gateOptions);
  return async (
    input: string | URL | K8sRequestLike,
    init?: K8sRequestLike
  ): Promise<TResult> => {
    const requestLike: K8sRequestLike =
      typeof input === "string" || input instanceof URL
        ? {
            path: String(input),
            method: init?.method ?? init?.httpMethod ?? "GET",
            ...(init?.body !== undefined ? { body: init.body } : {}),
          }
        : {
            path: input.path ?? input.url,
            method: input.method ?? init?.method ?? init?.httpMethod ?? "GET",
            ...(input.body ?? init?.body) !== undefined
              ? { body: input.body ?? init?.body }
              : {},
          };
    let operation: K8sOperation | undefined;
    try {
      operation = operationResolver
        ? operationResolver(requestLike)
        : parseKubernetesRequest(requestLike);
    } catch {
      const rejected = await gate.evaluateRejected(
        { tool: "k8s.unknown", request: requestLike },
        "adapter_extract_failed"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    if (!operation) {
      const rejected = await gate.evaluateRejected(
        { tool: "k8s.unknown", request: requestLike },
        "unknown_k8s_operation"
      );
      throw new CxpAdapterDeniedError(rejected);
    }
    const payload = buildKubernetesPayload(operation, requestLike.body);
    const hasResolver = resolveMandate !== undefined;
    let mandate: ExecutionMandate | undefined;
    if (hasResolver) {
      try {
        mandate = await resolveMandate!(requestLike, operation);
      } catch {
        const rejected = await gate.evaluateRejected(payload, "mandate_resolve_failed");
        throw new CxpAdapterDeniedError(rejected);
      }
    }
    const result =
      hasResolver && mandate == null
        ? await gate.evaluateMissingMandate(payload)
        : await gate.evaluate(payload, mandate);
    if (isDenied(result)) throw new CxpAdapterDeniedError(result);
    return fetchFn(input, init);
  };
}

interface K8sResourceInfo {
  readonly resource: string;
  readonly group: string;
}

const K8S_RESOURCE_MAP: Readonly<Record<string, K8sResourceInfo>> = {
  Pod: { resource: "pods", group: "" },
  Service: { resource: "services", group: "" },
  ConfigMap: { resource: "configmaps", group: "" },
  Secret: { resource: "secrets", group: "" },
  Namespace: { resource: "namespaces", group: "" },
  ServiceAccount: { resource: "serviceaccounts", group: "" },
  PersistentVolumeClaim: { resource: "persistentvolumeclaims", group: "" },
  PersistentVolume: { resource: "persistentvolumes", group: "" },
  Node: { resource: "nodes", group: "" },
  Event: { resource: "events", group: "" },
  Endpoints: { resource: "endpoints", group: "" },
  ReplicationController: { resource: "replicationcontrollers", group: "" },
  Deployment: { resource: "deployments", group: "apps" },
  StatefulSet: { resource: "statefulsets", group: "apps" },
  DaemonSet: { resource: "daemonsets", group: "apps" },
  ReplicaSet: { resource: "replicasets", group: "apps" },
  Role: { resource: "roles", group: "rbac.authorization.k8s.io" },
  RoleBinding: { resource: "rolebindings", group: "rbac.authorization.k8s.io" },
  ClusterRole: { resource: "clusterroles", group: "rbac.authorization.k8s.io" },
  ClusterRoleBinding: { resource: "clusterrolebindings", group: "rbac.authorization.k8s.io" },
  Job: { resource: "jobs", group: "batch" },
  CronJob: { resource: "cronjobs", group: "batch" },
  Ingress: { resource: "ingresses", group: "networking.k8s.io" },
  NetworkPolicy: { resource: "networkpolicies", group: "networking.k8s.io" },
  PodDisruptionBudget: { resource: "poddisruptionbudgets", group: "policy" },
  HorizontalPodAutoscaler: { resource: "horizontalpodautoscalers", group: "autoscaling" },
  StorageClass: { resource: "storageclasses", group: "storage.k8s.io" },
  Lease: { resource: "leases", group: "coordination.k8s.io" },
  CustomResourceDefinition: { resource: "customresourcedefinitions", group: "apiextensions.k8s.io" },
  MutatingWebhookConfiguration: {
    resource: "mutatingwebhookconfigurations",
    group: "admissionregistration.k8s.io",
  },
  ValidatingWebhookConfiguration: {
    resource: "validatingwebhookconfigurations",
    group: "admissionregistration.k8s.io",
  },
};

interface MethodVerbPrefix {
  readonly prefix: string;
  readonly verb: K8sVerb;
  readonly namespaced: boolean;
}

const METHOD_VERB_PREFIXES: readonly MethodVerbPrefix[] = [
  { prefix: "deleteCollectionNamespaced", verb: "deletecollection", namespaced: true },
  { prefix: "deleteCollection", verb: "deletecollection", namespaced: false },
  { prefix: "listNamespaced", verb: "list", namespaced: true },
  { prefix: "list", verb: "list", namespaced: false },
  { prefix: "readNamespaced", verb: "get", namespaced: true },
  { prefix: "read", verb: "get", namespaced: false },
  { prefix: "createNamespaced", verb: "create", namespaced: true },
  { prefix: "create", verb: "create", namespaced: false },
  { prefix: "replaceNamespaced", verb: "update", namespaced: true },
  { prefix: "replace", verb: "update", namespaced: false },
  { prefix: "patchNamespaced", verb: "patch", namespaced: true },
  { prefix: "patch", verb: "patch", namespaced: false },
  { prefix: "deleteNamespaced", verb: "delete", namespaced: true },
  { prefix: "delete", verb: "delete", namespaced: false },
];

const METHOD_SUBRESOURCE_SUFFIXES: readonly (readonly [string, string])[] = [
  ["EphemeralContainers", "ephemeralcontainers"],
  ["Portforward", "portforward"],
  ["PortForward", "portforward"],
  ["Status", "status"],
  ["Scale", "scale"],
  ["Log", "log"],
  ["Exec", "exec"],
  ["Attach", "attach"],
  ["Proxy", "proxy"],
  ["Eviction", "eviction"],
  ["Binding", "binding"],
  ["Token", "token"],
];

interface ParsedMethodCall {
  readonly operation: K8sOperation;
  readonly body?: unknown;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function parseK8sMethodCall(
  methodName: string,
  args: readonly unknown[]
): ParsedMethodCall | undefined {
  let name = methodName;
  let connect = false;
  if (name.startsWith("connect")) {
    const match = /^connect(?:Get|Post|Put|Delete|Head|Patch|Options)(.*)$/.exec(name);
    if (!match) return undefined;
    connect = true;
    name = match[1]!;
  }

  let matched: MethodVerbPrefix | undefined;
  if (connect) {
    let namespacedForConnect = false;
    if (name.startsWith("Namespaced")) {
      namespacedForConnect = true;
      name = name.slice("Namespaced".length);
    }
    matched = { prefix: "", verb: "get", namespaced: namespacedForConnect };
  } else {
    for (const candidate of METHOD_VERB_PREFIXES) {
      if (name.startsWith(candidate.prefix)) {
        matched = candidate;
        name = name.slice(candidate.prefix.length);
        break;
      }
    }
  }
  if (!matched) return undefined;

  let allNamespaces = false;
  if (name.endsWith("ForAllNamespaces")) {
    allNamespaces = true;
    name = name.slice(0, -"ForAllNamespaces".length);
  }

  let subresource: string | undefined;
  for (const [suffix, sub] of METHOD_SUBRESOURCE_SUFFIXES) {
    if (name.endsWith(suffix) && name.length > suffix.length) {
      subresource = sub;
      name = name.slice(0, -suffix.length);
      break;
    }
  }

  const info = K8S_RESOURCE_MAP[name];
  if (!info) return undefined;

  let verb = matched.verb;
  if (connect) {
    if (subresource === "exec") verb = "exec";
    else if (subresource === "attach") verb = "attach";
    else if (subresource === "portforward") verb = "portforward";
    else verb = "get";
  }

  let namespace = "";
  let reqName = "";
  let body: unknown;
  const bag =
    isPlainObject(args[0]) &&
    ("namespace" in args[0] || "name" in args[0] || "body" in args[0])
      ? args[0]
      : undefined;
  if (bag) {
    namespace = asString(bag.namespace);
    reqName = asString(bag.name);
    body = bag.body;
  } else if (verb === "list" || verb === "deletecollection") {
    namespace = matched.namespaced ? asString(args[0]) : "";
  } else if (verb === "get" || verb === "delete") {
    reqName = asString(args[0]);
    namespace = matched.namespaced ? asString(args[1]) : "";
  } else if (verb === "create") {
    if (matched.namespaced) {
      namespace = asString(args[0]);
      body = args[1];
    } else {
      body = args[0];
    }
  } else if (verb === "update" || verb === "patch") {
    reqName = asString(args[0]);
    if (matched.namespaced) {
      namespace = asString(args[1]);
      body = args[2];
    } else {
      body = args[1];
    }
  } else {
    reqName = asString(args[0]);
    namespace = matched.namespaced ? asString(args[1]) : "";
  }

  if (allNamespaces) namespace = "*";
  if (matched.namespaced && !allNamespaces && namespace.length === 0) return undefined;
  if (
    (verb === "get" || verb === "delete" || verb === "update" || verb === "patch") &&
    reqName.length === 0
  ) {
    return undefined;
  }

  return {
    operation: {
      verb,
      group: info.group,
      resource: info.resource,
      namespace,
      name: reqName,
      ...(subresource !== undefined ? { subresource } : {}),
    },
    ...(body !== undefined ? { body } : {}),
  };
}

/**
 * Wraps a generated `@kubernetes/client-node`-style API object (e.g.
 * `AppsV1Api`, `CoreV1Api`). Every operation method is parsed into a canonical
 * `verb/group/resource/namespace` operation and evaluated before the real
 * method can run. Unknown methods fail closed with a deny receipt.
 */
export function wrapKubernetesApi<T extends object>(
  api: T,
  options: AdapterGateOptions,
  existingGate?: AdapterGateContext
): T {
  assertKnownAdapterOptions(options as unknown as Record<string, unknown>);
  const gate = existingGate ?? createAdapterGate(options);
  return new Proxy(api, {
    get(target, prop, receiver) {
      const original = Reflect.get(target, prop, receiver);
      if (typeof original !== "function" || typeof prop !== "string") return original;
      const methodName = prop;
      return async (...args: unknown[]) => {
        const parsed = parseK8sMethodCall(methodName, args);
        if (!parsed) {
          const rejected = await gate.evaluateRejected(
            { tool: "k8s.unknown", method: methodName },
            `unknown_k8s_operation:${methodName}`
          );
          throw new CxpAdapterDeniedError(rejected);
        }
        const result = await evaluateKubernetesOperation(parsed.operation, gate, parsed.body);
        if (isDenied(result)) throw new CxpAdapterDeniedError(result);
        return original.apply(target, args);
      };
    },
  });
}




