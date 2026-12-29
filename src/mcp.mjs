#!/usr/bin/env node
/**
 * 极简 MCP stdio 传输层。
 * 协议：MCP 2024-11-05 及以上，每行一条 JSON-RPC 2.0。
 * stdout 只输出协议消息，日志一律写 stderr。
 * v1.1.0：工具调用串行队列化，避免流水线调用时报告读写交错。
 */
import { createInterface } from "node:readline";

const PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function rpcError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

export function startMcpServer({ serverInfo, tools, handlers }) {
  const log = (...args) => console.error(`[${serverInfo.name}]`, ...args);

  async function handleRequest(message) {
    const { method, params } = message;
    switch (method) {
      case "initialize": {
        const requested = params?.protocolVersion;
        const version = PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0];
        return { protocolVersion: version, capabilities: { tools: {} }, serverInfo };
      }
      case "ping":
        return {};
      case "tools/list":
        return { tools };
      case "tools/call": {
        const name = params?.name;
        const handler = handlers[name];
        if (!handler) throw rpcError(-32602, `未知工具: ${name}`);
        const result = await handler(params?.arguments ?? {});
        return {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: false,
        };
      }
      default:
        throw rpcError(-32601, `不支持的方法: ${method}`);
    }
  }

  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  let pending = 0;
  let stdinClosed = false;
  let queue = Promise.resolve();

  function maybeExit() {
    // 不显式调用 process.exit：让 stdout 缓冲完整 flush 后由事件循环自然退出
    if (stdinClosed && pending === 0) input.close();
  }

  input.on("line", (line) => {
    const text = line.trim();
    if (!text) return;
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      log("忽略非法 JSON 行:", text.slice(0, 200));
      return;
    }
    if (message.id === undefined || message.id === null) return;

    pending += 1;
    // 串行队列：保证 create_report / append_section / read_report 流水线顺序一致
    const task = queue.then(async () => {
      try {
        const result = await handleRequest(message);
        send({ jsonrpc: "2.0", id: message.id, result });
      } catch (error) {
        const code = error instanceof Error && "code" in error ? error.code : -32603;
        send({
          jsonrpc: "2.0", id: message.id,
          error: { code, message: error instanceof Error ? error.message : String(error) },
        });
      } finally {
        pending -= 1;
        maybeExit();
      }
    });
    queue = task.catch(() => {});
  });

  input.on("close", () => {
    stdinClosed = true;
    maybeExit();
  });

  process.on("unhandledRejection", (reason) => log("未捕获的异步异常:", reason));
  log(`${serverInfo.name} MCP ${serverInfo.version} 已启动；工具: ${tools.map((t) => t.name).join(", ")}`);
}
