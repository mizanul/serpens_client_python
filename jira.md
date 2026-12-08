Now that I can see your complete `LoggerService.ts`, the problem is clear. The issue is in the **single logger instance initialization at the bottom of the file (lines 527–543)**.

Your `LoggerService` class itself does not depend on Vite. Only the singleton initialization uses `import.meta.env`.

This is good news: you don't need to rewrite the logger or change your Jest architecture.

## **1. Recommended fix**

Keep `LoggerService` unchanged. Move the environment configuration into a separate file.

Create `src/config/appEnvironment.ts`:

```
interface AppEnvironment {
    ENVIRONMENT: string;
    SERVICE: string;
    APPLICATION: string;
}

const viteEnv = import.meta.env;

const appEnvironment: AppEnvironment = {
    ENVIRONMENT: viteEnv.ENVIRONMENT ?? "development",
    SERVICE: viteEnv.SERVICE || "sda-query-builder",
    APPLICATION: viteEnv.APPLICATION || "sda-query-builder",
};

export default appEnvironment;
```

However, this file still uses `import.meta.env`, so Jest must not import it directly.

Instead, I recommend the following simpler solution.

## **2. Best solution: Inject configuration into LoggerService**

Your constructor already accepts `LoggerConfig`. That's exactly what we need.

**LoggerService.ts**

Keep the class and its existing interfaces unchanged.

Remove lines 527–543:

```
const environment = import.meta.env?.ENVIRONMENT ?? "development";

const logger = new LoggerService({
    service: import.meta.env?.SERVICE || "sda-query-builder",
    application: import.meta.env?.APPLICATION || "sda-query-builder",
    environment,
    schemaVersion: 1,
    consoleEnabled: true,
    minLevel:
        environment === "production"
            ? "warning"
            : environment === "qa"
                ? "info"
                : "debug",
});

export default logger;
```

Replace them with:

```
export default LoggerService;
```

Create a new file called `logger.ts` in the same directory:

```
import { LoggerService } from "./LoggerService";

const environment = import.meta.env?.ENVIRONMENT ?? "development";

const logger = new LoggerService({
    service: import.meta.env?.SERVICE || "sda-query-builder",
    application: import.meta.env?.APPLICATION || "sda-query-builder",
    environment,
    schemaVersion: 1,
    consoleEnabled: true,
    minLevel:
        environment === "production"
            ? "warning"
            : environment === "qa"
                ? "info"
                : "debug",
});

export default logger;
```

Update your logging `index.ts`:

```
export { default as logger } from "./logger";
export { ev } from "./events";
export * from "./loggingHelpers";
export { LoggerService } from "./LoggerService";
```

Your tests can now import `LoggerService` directly without loading the Vite-specific singleton.

For example:

```
import { LoggerService } from "../../../services/logging/LoggerService";
```

For tests importing the default logger, mock `logger.ts` or configure its environment separately.

## **3. Important: Fix your timestamp initialization too**

I noticed another issue in your class.

You declare:

```
private timeStamp: string;
```

But initialize it only inside `startSession()`.

Your constructor calls:

```
this.sessionId = this.generateSessionId();
```

It never initializes `timeStamp`.

Consequently, logging before `startSession()` produces an undefined timestamp.

Change the declaration to:

```
private timeStamp: string = new Date().toISOString();
```

And keep `startSession()` updating it.

## **4. Expected architecture**

**Vite application**

**logger.ts**

Vite environment configuration + singleton

**LoggerService.ts**

Environment-independent logging implementation

**Jest tests**

Import LoggerService directly without loading Vite configuration

**My recommendation:** Use this separation. It makes your logging implementation independent of Vite and easier to reuse in Node.js services, Jest tests, and other applications.

One additional thing: your existing `loggingHelpers.test.ts` imports from `services/logging/index.ts`, so check whether that test actually needs the singleton. If it only tests helper functions, import `loggingHelpers` directly rather than the barrel index. That avoids unnecessarily loading the logger singleton.



---

```
// LoggerService.ts

// ============================================================
// TYPES
// ============================================================

export type LogLevel =
  | "debug"
  | "info"
  | "warning"
  | "error";


export type LogAttributes = Record<string, unknown>;


export interface LogEntry {
  /**
   * Event timestamp in ISO-8601 format.
   */
  ts: string;

  /**
   * Log severity.
   */
  level: LogLevel;

  /**
   * Dot-separated event name.
   *
   * Examples:
   * filter.created
   * filter.options.fetch.started
   * filter.cube_api.request.failed
   */
  event: string;

  /**
   * Name of the service producing the log.
   *
   * Example:
   * sda-query-builder
   */
  service: string;

  /**
   * Application/product name.
   *
   * Example:
   * SDA
   */
  application: string;

  /**
   * Runtime environment.
   *
   * Example:
   * development
   * qa
   * staging
   * production
   */
  environment: string;

  /**
   * Host/runtime identifier.
   *
   * For a browser application this may be the browser/client
   * identifier rather than a physical server hostname.
   */
  host: string;

  /**
   * uid/runtime user identifier.
   *
   * This identifier will be available after user authentication
   */
  uid: string;

  /**
   * Identifies the user's application session.
   */
  session_id: string;

  /**
   * Identifies a specific operation/workflow.
   */
  trace_id?: string;

  /**
   * Version of this log schema.
   */
  schema_version: number;

  /**
   * Human-readable description of the event.
   */
  message?: string;

  /**
   * Application-specific data.
   *
   * This is intentionally opaque to the logging schema.
   */
  attrs: LogAttributes;
}


// ============================================================
// CONFIGURATION
// ============================================================

export interface LoggerConfig {
  service: string;
  application: string;
  environment: string;

  /**
   * Optional host identifier.
   *
   * If not supplied, LoggerService will generate a browser
   * client identifier.
   */
  host?: string;

  /**
   * Current logging schema version.
   */
  schemaVersion?: number;

  /**
   * Enable/disable console output.
   */
  consoleEnabled?: boolean;

  /**
   * Minimum level to output.
   *
   * Example:
   *
   * "debug"     -> everything
   * "info"      -> info, warning, error
   * "warning"   -> warning, error
   * "error"     -> error only
   */
  minLevel?: LogLevel;
}


// ============================================================
// LOGGER SERVICE
// ============================================================

export class LoggerService {
  private readonly service: string;
  private readonly application: string;
  private readonly environment: string;
  private readonly host: string;
  private readonly schemaVersion: number;
  private readonly consoleEnabled: boolean;
  private readonly minLevel: LogLevel;

  /**
   * Session ID remains constant for the lifetime of this
   * LoggerService instance.
   */
  private sessionId: string;

  private timeStamp: string;

  /**
   * Used to generate trace IDs.
   */
  private traceCounter = 0;

  constructor(config: LoggerConfig) {
    this.service = config.service;
    this.application = config.application;
    this.environment = config.environment;
    this.host = config.host ?? this.getClientHost();
    this.schemaVersion = config.schemaVersion ?? 1;
    this.consoleEnabled = config.consoleEnabled ?? true;
    this.minLevel = config.minLevel ?? "debug";
    this.sessionId = this.generateSessionId();
  }


  // ==========================================================
  // SESSION
  // ==========================================================

  /**
   * Starts a new application logging session.
   *
   * Returns the generated session ID.
   */
  public startSession(): string {
    this.sessionId = this.generateSessionId();
    this.timeStamp=new Date().toISOString();
    return this.sessionId;
  }


  /**
   * Returns the current session ID.
   */
  public getSessionId(): string {
    return this.sessionId;
  }

  /**
   * Returns the current timestamp.
   */
  public getTimeStamp(): string {
    return this.timeStamp;
  }

  /**
   * Returns the current User ID.
   * THis (uid) will be avaiable after 
   * sucessful user authentication is done
   */
  public getUID(): string {
    return "sda_authenticated_user";
  }


  // ==========================================================
  // TRACE
  // ==========================================================

  /**
   * Generates a trace ID for an operation/workflow.
   *
   * Multiple log entries belonging to the same operation
   * should use the same trace ID.
   */
  public newTraceId(): string {
    this.traceCounter += 1;

    return [
      this.sessionId,
      Date.now().toString(36),
      this.traceCounter.toString(36),
      this.randomId(),
    ].join("-");
  }


  // ==========================================================
  // DEBUG
  // ==========================================================

  public debug(
    event: string,
    message?: string,
    traceId?: string,
    attrs: LogAttributes = {}
  ): void {
    this.write(
      "debug",
      event,
      message,
      traceId,
      attrs
    );
  }


  // ==========================================================
  // INFO
  // ==========================================================

  public info(
    event: string,
    message?: string,
    traceId?: string,
    attrs: LogAttributes = {}
  ): void {
    this.write(
      "info",
      event,
      message,
      traceId,
      attrs
    );
  }


  // ==========================================================
  // WARNING
  // ==========================================================

  public warn(
    event: string,
    message?: string,
    traceId?: string,
    attrs: LogAttributes = {}
  ): void {
    this.write(
      "warning",
      event,
      message,
      traceId,
      attrs
    );
  }


  // ==========================================================
  // ERROR
  // ==========================================================

  public error(
    event: string,
    message?: string,
    traceId?: string,
    attrs: LogAttributes = {}
  ): void {
    this.write(
      "error",
      event,
      message,
      traceId,
      attrs
    );
  }


  // ==========================================================
  // CORE LOGGING
  // ==========================================================

  private write(
    level: LogLevel,
    event: string,
    message?: string,
    traceId?: string,
    attrs: LogAttributes = {}
  ): void {

    // --------------------------------------------------------
    // Check minimum level
    // --------------------------------------------------------

    if (!this.shouldLog(level)) {
      return;
    }

    // --------------------------------------------------------
    // Build standard log entry
    // --------------------------------------------------------

    const logEntry: LogEntry = {
      ts: this.timeStamp,
      level,
      event,
      service: this.service,
      application: this.application,
      environment: this.environment,
      host: this.host,
      uid:  this.getUID(),
      session_id: this.sessionId,
      ...(traceId !== undefined && {
        trace_id: traceId,
      }),
      schema_version: this.schemaVersion,
      ...(message !== undefined && {
        message,
      }),
      attrs,
    };


    // --------------------------------------------------------
    // Console output
    // --------------------------------------------------------

    if (this.consoleEnabled) {
      this.writeToConsole(
        level,
        logEntry
      );
    }

    // --------------------------------------------------------
    // Phase 2 and 3
    // --------------------------------------------------------
    //
    // This is where we can later add:
    //
    // sendToBackend(logEntry)
    //
    // or:
    //
    // sendToLogFile(logEntry)
    //
    // or both
    //
    // --------------------------------------------------------
  }


  // ==========================================================
  // CONSOLE
  // ==========================================================

  private writeToConsole(
    level: LogLevel,
    logEntry: LogEntry
  ): void {

    const output =
      JSON.stringify(logEntry);
    switch (level) {
      case "debug":
        console.debug(output);
        break;
      case "info":
        console.info(output);
        break;
      case "warning":
        console.warn(output);
        break;
      case "error":
        console.error(output);
        break;
      default:
        console.log(output);
    }
  }


  // ==========================================================
  // LOG LEVEL FILTERING
  // ==========================================================

  private shouldLog(
    level: LogLevel
  ): boolean {

    const levels: Record<
      LogLevel,
      number
    > = {
      debug: 10,
      info: 20,
      warning: 30,
      error: 40,
    };

    return (
      levels[level] >=
      levels[this.minLevel]
    );
  }

  // ==========================================================
  // SESSION ID
  // ==========================================================

  private generateSessionId(): string {

    const timestamp =
      new Date()
        .toISOString()
        .replace(
          /[-:.TZ]/g,
          ""
        );

    return [
      this.service,
      timestamp,
      this.randomId(),
    ].join(".");
  }


  // ==========================================================
  // CLIENT / HOST IDENTIFIER
  // ==========================================================

  private getClientHost(): string {

    /**
     * Browser applications do not have access to the actual
     * server hostname/IP in a reliable way.
     *
     * Therefore we use a browser/client identifier here.
     *
     * Maybe in the Phase 2, we can get from backend service.
     */

    if (typeof window === "undefined") {
      return "unknown";
    }
    const browserHost = window.location.hostname;
    return browserHost || "browser";
  }


  // ==========================================================
  // RANDOM ID
  // ==========================================================

  private randomId(): string {

    if (
      typeof crypto !== "undefined" &&
      typeof crypto.randomUUID === "function"
    ) {
      return crypto.randomUUID();
    }

    return Math.random()
      .toString(36)
      .substring(2, 14);
  }
}


// ============================================================
// SINGLE LOGGER INSTANCE
// ============================================================

const environment =  import.meta.env?.ENVIRONMENT ?? "development";

const logger = new LoggerService({
  service: import.meta.env?.SERVICE || "sda-query-builder",
  application: import.meta.env?.APPLICATION || "sda-query-builder",
  environment,
  schemaVersion: 1,
  consoleEnabled: true,
  minLevel: 
    environment ==="production"
    ? "warning"
    : environment ==="qa"
    ? "info"
    :"debug",
});

export default logger;




```
```

ts-jest[config] (WARN) message TS151001: If you have issues related to imports, you should consider setting `esModuleInterop` to `true` in your TypeScript configuration file (usually `tsconfig.json`). See https://blogs.msdn.microsoft.com/typescript/2018/01/31/announcing-typescript-2-7/#easier-ecmascript-module-interoperability for more information.
ts-jest[config] (WARN) message TS151001: If you have issues related to imports, you should consider setting `esModuleInterop` to `true` in your TypeScript configuration file (usually `tsconfig.json`). See https://blogs.msdn.microsoft.com/typescript/2018/01/31/announcing-typescript-2-7/#easier-ecmascript-module-interoperability for more information.
PASS src/test/services/logging/events.test.ts
FAIL src/test/services/logging/loggingHelpers.test.ts
  ● Test suite failed to run
    Jest encountered an unexpected token
    Jest failed to parse a file. This happens e.g. when your code or its dependencies use non-standard JavaScript syntax, or when Jest is not configured to support such syntax.
    Out of the box Jest supports Babel, which will be used to transform your files into valid JS based on your Babel configuration.
    By default "node_modules" folder is ignored by transformers.
    Here's what you can do:
     • If you are trying to use ECMAScript Modules, see https://jestjs.io/docs/ecmascript-modules for how to enable it.
     • If you are trying to use TypeScript, see https://jestjs.io/docs/getting-started#using-typescript
     • To have some of your "node_modules" files transformed, you can specify a custom "transformIgnorePatterns" in your config.
     • If you need a custom transformation specify a "transform" option in your config.
     • If you simply want to mock your non-JS modules (e.g. binary assets) you can stub them out with the "moduleNameMapper" config option.
    You'll find more details and examples of these config options in the docs:
    https://jestjs.io/docs/configuration
    For information about custom transformations, see:
    https://jestjs.io/docs/code-transformation
    Details:
    /builds/es/stss/tools/sda/stss_sda/web/src/services/logging/LoggerService.ts:298
    const environment = import.meta.env?.ENVIRONMENT ?? "development";
                               ^^^^
    SyntaxError: Cannot use 'import.meta' outside a module
    > 1 | export {default as logger} from "./LoggerService";
        | ^
      2 | export { ev } from "./events";
      3 | export * from "./loggingHelpers";
      at Runtime.createScriptFromCode (node_modules/jest-runtime/build/index.js:1505:14)
      at Object.<anonymous> (src/services/logging/index.ts:1:1)
      at Object.<anonymous> (src/test/services/logging/loggingHelpers.test.ts:9:1)
FAIL src/test/services/logging/LoggerService.test.ts
  ● Test suite failed to run
    Jest encountered an unexpected token
    Jest failed to parse a file. This happens e.g. when your code or its dependencies use non-standard JavaScript syntax, or when Jest is not configured to support such syntax.
    Out of the box Jest supports Babel, which will be used to transform your files into valid JS based on your Babel configuration.
    By default "node_modules" folder is ignored by transformers.
    Here's what you can do:
     • If you are trying to use ECMAScript Modules, see https://jestjs.io/docs/ecmascript-modules for how to enable it.
     • If you are trying to use TypeScript, see https://jestjs.io/docs/getting-started#using-typescript
     • To have some of your "node_modules" files transformed, you can specify a custom "transformIgnorePatterns" in your config.
     • If you need a custom transformation specify a "transform" option in your config.
     • If you simply want to mock your non-JS modules (e.g. binary assets) you can stub them out with the "moduleNameMapper" config option.
    You'll find more details and examples of these config options in the docs:
    https://jestjs.io/docs/configuration
    For information about custom transformations, see:
    https://jestjs.io/docs/code-transformation
    Details:
    /builds/es/stss/tools/sda/stss_sda/web/src/services/logging/LoggerService.ts:298
    const environment = import.meta.env?.ENVIRONMENT ?? "development";
                               ^^^^
    SyntaxError: Cannot use 'import.meta' outside a module
       8 | } from "@jest/globals";
       9 |
    > 10 | import {LoggerService} from "../../../services/logging/LoggerService";
         | ^
      11 |
      12 |
      13 | describe("LoggerService", () => {
      at Runtime.createScriptFromCode (node_modules/jest-runtime/build/index.js:1505:14)
      at Object.<anonymous> (src/test/services/logging/LoggerService.test.ts:10:1)
Test Suites: 2 failed, 1 passed, 3 total
Tests:       55 passed, 55 total
Snapshots:   0 total
Time:        1.008 s
Ran all test suites.
Cleaning up project directory and file based variables
00:00
ERROR: Job failed: command terminated with exit code 1


```





```


import {
  describe,
  test,
  expect,
  beforeEach,
  afterEach,
} from "@jest/globals";

import {LoggerService} from "../../../services/logging/LoggerService";


describe("LoggerService", () => {
  let logger: LoggerService;

  beforeEach(() => {
    logger = new LoggerService({
      service: "test-service",
      application: "TEST",
      environment: "test",
      host: "test.local",
      schemaVersion: 1,
      consoleEnabled: true,
      minLevel: "debug",
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  // ============================================================
  // CONSTRUCTOR
  // ============================================================

  describe("constructor", () => {
    test("creates logger with supplied configuration", () => {
      expect(logger.getSessionId()).toBeDefined();
      expect(logger.getSessionId()).toContain("test-service");
    });

    test("uses default schema version when not provided", () => {
      const testLogger = new LoggerService({
        service: "test-service",
        application: "TEST",
        environment: "test",
      });

      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      testLogger.info("test.event");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.schema_version).toBe(1);
    });
  });

  // ============================================================
  // SESSION
  // ============================================================

  describe("session", () => {
    test("creates a session ID", () => {
      const sessionId = logger.getSessionId();

      expect(sessionId).toBeDefined();
      expect(typeof sessionId).toBe("string");
      expect(sessionId.length).toBeGreaterThan(0);
      expect(sessionId).toContain("test-service");
    });

    test("returns the same session ID until session is restarted", () => {
      const sessionId1 = logger.getSessionId();
      const sessionId2 = logger.getSessionId();

      expect(sessionId1).toBe(sessionId2);
    });

    test("startSession creates a new session ID", () => {
      const oldSessionId = logger.getSessionId();

      const newSessionId = logger.startSession();

      expect(newSessionId).toBeDefined();
      expect(newSessionId).not.toBe(oldSessionId);
      expect(logger.getSessionId()).toBe(newSessionId);
    });
  });

  // ============================================================
  // TRACE ID
  // ============================================================

  describe("trace ID", () => {
    test("creates a trace ID", () => {
      const traceId = logger.newTraceId();

      expect(traceId).toBeDefined();
      expect(typeof traceId).toBe("string");
      expect(traceId.length).toBeGreaterThan(0);
    });

    test("trace ID contains the session ID", () => {
      const traceId = logger.newTraceId();

      expect(traceId).toContain(logger.getSessionId());
    });

    test("creates unique trace IDs", () => {
      const traceId1 = logger.newTraceId();
      const traceId2 = logger.newTraceId();

      expect(traceId1).not.toBe(traceId2);
    });
  });

  // ============================================================
  // DEBUG
  // ============================================================

  describe("debug", () => {
    test("logs debug messages", () => {
      const consoleSpy = jest
        .spyOn(console, "debug")
        .mockImplementation(() => {});

      logger.debug(
        "test.debug",
        "Debug message"
      );

      expect(consoleSpy).toHaveBeenCalledTimes(1);

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.level).toBe("debug");
      expect(entry.event).toBe("test.debug");
      expect(entry.message).toBe("Debug message");
    });
  });

  // ============================================================
  // INFO
  // ============================================================

  describe("info", () => {
    test("logs info messages", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info(
        "query.completed",
        "Query completed"
      );

      expect(consoleSpy).toHaveBeenCalledTimes(1);

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.level).toBe("info");
      expect(entry.event).toBe("query.completed");
      expect(entry.message).toBe("Query completed");
    });

    test("logs attributes", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info(
        "query.completed",
        "Query completed",
        undefined,
        {
          row_count: 100,
          duration_ms: 250,
        }
      );

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.attrs).toEqual({
        row_count: 100,
        duration_ms: 250,
      });
    });
  });

  // ============================================================
  // WARNING
  // ============================================================

  describe("warning", () => {
    test("logs warning messages", () => {
      const consoleSpy = jest
        .spyOn(console, "warn")
        .mockImplementation(() => {});

      logger.warning(
        "query.slow",
        "Query is slow"
      );

      expect(consoleSpy).toHaveBeenCalledTimes(1);

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.level).toBe("warning");
      expect(entry.event).toBe("query.slow");
      expect(entry.message).toBe("Query is slow");
    });
  });

  // ============================================================
  // ERROR
  // ============================================================

  describe("error", () => {
    test("logs error messages", () => {
      const consoleSpy = jest
        .spyOn(console, "error")
        .mockImplementation(() => {});

      logger.error(
        "query.failed",
        "Query failed"
      );

      expect(consoleSpy).toHaveBeenCalledTimes(1);

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.level).toBe("error");
      expect(entry.event).toBe("query.failed");
      expect(entry.message).toBe("Query failed");
    });
  });

  // ============================================================
  // TRACE ID IN LOG
  // ============================================================

  describe("trace ID in log entry", () => {
    test("includes trace_id when provided", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const traceId = logger.newTraceId();

      logger.info(
        "query.started",
        "Query started",
        traceId
      );

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.trace_id).toBe(traceId);
    });

    test("does not include trace_id when not provided", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info("query.started");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry).not.toHaveProperty("trace_id");
    });
  });

  // ============================================================
  // MESSAGE
  // ============================================================

  describe("message", () => {
    test("includes message when provided", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info(
        "test.event",
        "Test message"
      );

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.message).toBe("Test message");
    });

    test("does not include message when undefined", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info("test.event");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry).not.toHaveProperty("message");
    });
  });

  // ============================================================
  // STRUCTURED LOG FIELDS
  // ============================================================

  describe("structured log entry", () => {
    test("contains all required fields", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const traceId = logger.newTraceId();

      logger.info(
        "query.completed",
        "Query completed",
        traceId,
        {
          row_count: 50,
        }
      );

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry).toEqual(
        expect.objectContaining({
          level: "info",
          event: "query.completed",
          service: "test-service",
          application: "TEST",
          environment: "test",
          host: "test.local",
          session_id: logger.getSessionId(),
          trace_id: traceId,
          schema_version: 1,
          message: "Query completed",
          attrs: {
            row_count: 50,
          },
        })
      );

      expect(entry.ts).toBeDefined();
    });

    test("timestamp is a valid ISO timestamp", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info("test.event");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.ts).toBeDefined();

      const date = new Date(entry.ts);

      expect(date.toString()).not.toBe("Invalid Date");
    });
  });

  // ============================================================
  // CONSOLE ENABLED
  // ============================================================

  describe("consoleEnabled", () => {
    test("writes to console when enabled", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info("test.event");

      expect(consoleSpy).toHaveBeenCalledTimes(1);
    });

    test("does not write to console when disabled", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test-service",
        application: "TEST",
        environment: "test",
        consoleEnabled: false,
      });

      testLogger.info("test.event");

      expect(consoleSpy).not.toHaveBeenCalled();
    });
  });

  // ============================================================
  // MINIMUM LOG LEVEL
  // ============================================================

  describe("minimum log level", () => {
    test("debug level allows all log levels", () => {
      const debugSpy = jest
        .spyOn(console, "debug")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "debug",
      });

      testLogger.debug("debug.event");

      expect(debugSpy).toHaveBeenCalledTimes(1);
    });

    test("info level filters debug messages", () => {
      const debugSpy = jest
        .spyOn(console, "debug")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "info",
      });

      testLogger.debug("debug.event");

      expect(debugSpy).not.toHaveBeenCalled();
    });

    test("info level allows info messages", () => {
      const infoSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "info",
      });

      testLogger.info("info.event");

      expect(infoSpy).toHaveBeenCalledTimes(1);
    });

    test("warning level filters info messages", () => {
      const infoSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "warning",
      });

      testLogger.info("info.event");

      expect(infoSpy).not.toHaveBeenCalled();
    });

    test("warning level allows warning messages", () => {
      const warningSpy = jest
        .spyOn(console, "warn")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "warning",
      });

      testLogger.warning("warning.event");

      expect(warningSpy).toHaveBeenCalledTimes(1);
    });

    test("error level filters warning messages", () => {
      const warningSpy = jest
        .spyOn(console, "warn")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "error",
      });

      testLogger.warning("warning.event");

      expect(warningSpy).not.toHaveBeenCalled();
    });

    test("error level allows error messages", () => {
      const errorSpy = jest
        .spyOn(console, "error")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test",
        application: "TEST",
        environment: "test",
        minLevel: "error",
      });

      testLogger.error("error.event");

      expect(errorSpy).toHaveBeenCalledTimes(1);
    });
  });

  // ============================================================
  // HOST
  // ============================================================

  describe("host", () => {
    test("uses configured host", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test-service",
        application: "TEST",
        environment: "test",
        host: "qa.example.com",
      });

      testLogger.info("test.event");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.host).toBe("qa.example.com");
    });

    test("uses browser hostname when host is not provided", () => {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: {
          hostname: "localhost",
        },
      });

      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      const testLogger = new LoggerService({
        service: "test-service",
        application: "TEST",
        environment: "test",
      });

      testLogger.info("test.event");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.host).toBe("localhost");
    });
  });

  // ============================================================
  // ATTRIBUTES
  // ============================================================

  describe("attributes", () => {
    test("supports multiple attribute types", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info(
        "test.event",
        undefined,
        undefined,
        {
          string_value: "hello",
          number_value: 123,
          boolean_value: true,
          null_value: null,
          object_value: {
            id: 1,
          },
          array_value: [1, 2, 3],
        }
      );

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.attrs.string_value).toBe("hello");
      expect(entry.attrs.number_value).toBe(123);
      expect(entry.attrs.boolean_value).toBe(true);
      expect(entry.attrs.null_value).toBeNull();
      expect(entry.attrs.object_value).toEqual({
        id: 1,
      });
      expect(entry.attrs.array_value).toEqual([1, 2, 3]);
    });

    test("uses empty object when attributes are not provided", () => {
      const consoleSpy = jest
        .spyOn(console, "info")
        .mockImplementation(() => {});

      logger.info("test.event");

      const entry = JSON.parse(consoleSpy.mock.calls[0][0]);

      expect(entry.attrs).toEqual({});
    });
  });
});



```
```
npm test
> SSTS_SDA@0.0.0 test
> jest
FAIL src/test/services/logging/loggingHelpers.test.ts
  ● Test suite failed to run
    Jest encountered an unexpected token
    Jest failed to parse a file. This happens e.g. when your code or its dependencies use non-standard JavaScript syntax, or when Jest is not configured to support such syntax.
    Out of the box Jest supports Babel, which will be used to transform your files into valid JS based on your Babel configuration.
    By default "node_modules" folder is ignored by transformers.
    Here's what you can do:
     • If you are trying to use ECMAScript Modules, see https://jestjs.io/docs/ecmascript-modules for how to enable it.
     • If you are trying to use TypeScript, see https://jestjs.io/docs/getting-started#using-typescript
     • To have some of your "node_modules" files transformed, you can specify a custom "transformIgnorePatterns" in your config.
     • If you need a custom transformation specify a "transform" option in your config.
     • If you simply want to mock your non-JS modules (e.g. binary assets) you can stub them out with the "moduleNameMapper" config option.
    You'll find more details and examples of these config options in the docs:
    https://jestjs.io/docs/configuration
    For information about custom transformations, see:
    https://jestjs.io/docs/code-transformation
    Details:
    /builds/es/stss/tools/sda/stss_sda/web/src/test/services/logging/loggingHelpers.test.ts:1
    ({"Object.<anonymous>":function(module,exports,require,__dirname,__filename,jest){import { describe, test, expect } from "@jest/globals";
                                                                                      ^^^^^^
    SyntaxError: Cannot use import statement outside a module
      at Runtime.createScriptFromCode (node_modules/jest-runtime/build/index.js:1505:14)
FAIL src/test/services/logging/events.test.ts
  ● Test suite failed to run
    Jest encountered an unexpected token
    Jest failed to parse a file. This happens e.g. when your code or its dependencies use non-standard JavaScript syntax, or when Jest is not configured to support such syntax.
    Out of the box Jest supports Babel, which will be used to transform your files into valid JS based on your Babel configuration.
    By default "node_modules" folder is ignored by transformers.
    Here's what you can do:
     • If you are trying to use ECMAScript Modules, see https://jestjs.io/docs/ecmascript-modules for how to enable it.
     • If you are trying to use TypeScript, see https://jestjs.io/docs/getting-started#using-typescript
     • To have some of your "node_modules" files transformed, you can specify a custom "transformIgnorePatterns" in your config.
     • If you need a custom transformation specify a "transform" option in your config.
     • If you simply want to mock your non-JS modules (e.g. binary assets) you can stub them out with the "moduleNameMapper" config option.
    You'll find more details and examples of these config options in the docs:
    https://jestjs.io/docs/configuration
    For information about custom transformations, see:
    https://jestjs.io/docs/code-transformation
    Details:
    /builds/es/stss/tools/sda/stss_sda/web/src/test/services/logging/events.test.ts:1
    ({"Object.<anonymous>":function(module,exports,require,__dirname,__filename,jest){import { describe, test, expect } from "@jest/globals";
                                                                                      ^^^^^^
    SyntaxError: Cannot use import statement outside a module
      at Runtime.createScriptFromCode (node_modules/jest-runtime/build/index.js:1505:14)
FAIL src/test/services/logging/LoggerService.test.ts
  ● Test suite failed to run
    Jest encountered an unexpected token
    Jest failed to parse a file. This happens e.g. when your code or its dependencies use non-standard JavaScript syntax, or when Jest is not configured to support such syntax.
    Out of the box Jest supports Babel, which will be used to transform your files into valid JS based on your Babel configuration.
    By default "node_modules" folder is ignored by transformers.
    Here's what you can do:
     • If you are trying to use ECMAScript Modules, see https://jestjs.io/docs/ecmascript-modules for how to enable it.
     • If you are trying to use TypeScript, see https://jestjs.io/docs/getting-started#using-typescript
     • To have some of your "node_modules" files transformed, you can specify a custom "transformIgnorePatterns" in your config.
     • If you need a custom transformation specify a "transform" option in your config.
     • If you simply want to mock your non-JS modules (e.g. binary assets) you can stub them out with the "moduleNameMapper" config option.
    You'll find more details and examples of these config options in the docs:
    https://jestjs.io/docs/configuration
    For information about custom transformations, see:
    https://jestjs.io/docs/code-transformation
    Details:
    SyntaxError: /builds/es/stss/tools/sda/stss_sda/web/src/test/services/logging/LoggerService.test.ts: Missing semicolon. (14:12)
      12 |
      13 | describe("LoggerService", () => {
    > 14 |   let logger: LoggerService;
         |             ^
      15 |
      16 |   beforeEach(() => {
      17 |     logger = new LoggerService({
      at constructor (node_modules/@babel/parser/src/parse-error.ts:95:45)
      at Parser.toParseError [as raise] (node_modules/@babel/parser/src/tokenizer/index.ts:1504:19)
      at Parser.raise [as semicolon] (node_modules/@babel/parser/src/parser/util.ts:149:10)
      at Parser.semicolon [as parseVarStatement] (node_modules/@babel/parser/src/parser/statement.ts:1252:10)
      at Parser.parseVarStatement [as parseStatementContent] (node_modules/@babel/parser/src/parser/statement.ts:612:21)
      at Parser.parseStatementContent [as parseStatementLike] (node_modules/@babel/parser/src/parser/statement.ts:482:17)
      at Parser.parseStatementLike [as parseStatementListItem] (node_modules/@babel/parser/src/parser/statement.ts:431:17)
      at Parser.parseStatementListItem [as parseBlockOrModuleBlockBody] (node_modules/@babel/parser/src/parser/statement.ts:1444:16)
      at Parser.parseBlockOrModuleBlockBody [as parseBlockBody] (node_modules/@babel/parser/src/parser/statement.ts:1417:10)
      at Parser.parseBlockBody [as parseBlock] (node_modules/@babel/parser/src/parser/statement.ts:1385:10)
      at Parser.parseBlock [as parseFunctionBody] (node_modules/@babel/parser/src/parser/expression.ts:2621:24)
      at Parser.parseFunctionBody [as parseArrowExpression] (node_modules/@babel/parser/src/parser/expression.ts:2562:10)
      at Parser.parseArrowExpression [as parseParenAndDistinguishExpression] (node_modules/@babel/parser/src/parser/expression.ts:1850:12)
      at Parser.parseParenAndDistinguishExpression [as parseExprAtom] (node_modules/@babel/parser/src/parser/expression.ts:1170:21)
      at Parser.parseExprAtom [as parseExprSubscripts] (node_modules/@babel/parser/src/parser/expression.ts:742:23)
      at Parser.parseExprSubscripts [as parseUpdate] (node_modules/@babel/parser/src/parser/expression.ts:721:21)
      at Parser.parseUpdate [as parseMaybeUnary] (node_modules/@babel/parser/src/parser/expression.ts:683:23)
      at Parser.parseMaybeUnary [as parseMaybeUnaryOrPrivate] (node_modules/@babel/parser/src/parser/expression.ts:417:14)
      at Parser.parseMaybeUnaryOrPrivate [as parseExprOps] (node_modules/@babel/parser/src/parser/expression.ts:429:23)
      at Parser.parseExprOps [as parseMaybeConditional] (node_modules/@babel/parser/src/parser/expression.ts:384:23)
      at Parser.parseMaybeConditional [as parseMaybeAssign] (node_modules/@babel/parser/src/parser/expression.ts:301:21)
      at parseMaybeAssign (node_modules/@babel/parser/src/parser/expression.ts:257:12)
      at Parser.callback [as allowInAnd] (node_modules/@babel/parser/src/parser/expression.ts:3197:12)
      at Parser.allowInAnd [as parseMaybeAssignAllowIn] (node_modules/@babel/parser/src/parser/expression.ts:256:17)
      at Parser.parseMaybeAssignAllowIn [as parseMaybeAssignAllowInOrVoidPattern] (node_modules/@babel/parser/src/parser/expression.ts:3311:17)
      at Parser.parseMaybeAssignAllowInOrVoidPattern [as parseExprListItem] (node_modules/@babel/parser/src/parser/expression.ts:2793:18)
      at Parser.parseExprListItem [as parseCallExpressionArguments] (node_modules/@babel/parser/src/parser/expression.ts:1042:14)
      at Parser.parseCallExpressionArguments [as parseCoverCallAndAsyncArrowHead] (node_modules/@babel/parser/src/parser/expression.ts:922:29)
      at Parser.parseCoverCallAndAsyncArrowHead [as parseSubscript] (node_modules/@babel/parser/src/parser/expression.ts:804:19)
      at Parser.parseSubscript [as parseSubscripts] (node_modules/@babel/parser/src/parser/expression.ts:763:19)
      at Parser.parseSubscripts [as parseExprSubscripts] (node_modules/@babel/parser/src/parser/expression.ts:748:17)
      at Parser.parseExprSubscripts [as parseUpdate] (node_modules/@babel/parser/src/parser/expression.ts:721:21)
      at Parser.parseUpdate [as parseMaybeUnary] (node_modules/@babel/parser/src/parser/expression.ts:683:23)
      at Parser.parseMaybeUnary [as parseMaybeUnaryOrPrivate] (node_modules/@babel/parser/src/parser/expression.ts:417:14)
      at Parser.parseMaybeUnaryOrPrivate [as parseExprOps] (node_modules/@babel/parser/src/parser/expression.ts:429:23)
      at Parser.parseExprOps [as parseMaybeConditional] (node_modules/@babel/parser/src/parser/expression.ts:384:23)
      at Parser.parseMaybeConditional [as parseMaybeAssign] (node_modules/@babel/parser/src/parser/expression.ts:301:21)
      at Parser.parseMaybeAssign [as parseExpressionBase] (node_modules/@babel/parser/src/parser/expression.ts:226:23)
      at parseExpressionBase (node_modules/@babel/parser/src/parser/expression.ts:217:39)
      at Parser.callback [as allowInAnd] (node_modules/@babel/parser/src/parser/expression.ts:3192:16)
      at Parser.allowInAnd [as parseExpression] (node_modules/@babel/parser/src/parser/expression.ts:217:17)
      at Parser.parseExpression [as parseStatementContent] (node_modules/@babel/parser/src/parser/statement.ts:688:23)
      at Parser.parseStatementContent [as parseStatementLike] (node_modules/@babel/parser/src/parser/statement.ts:482:17)
      at Parser.parseStatementLike [as parseModuleItem] (node_modules/@babel/parser/src/parser/statement.ts:419:17)
      at Parser.parseModuleItem [as parseBlockOrModuleBlockBody] (node_modules/@babel/parser/src/parser/statement.ts:1443:16)
      at Parser.parseBlockOrModuleBlockBody [as parseBlockBody] (node_modules/@babel/parser/src/parser/statement.ts:1417:10)
      at Parser.parseBlockBody [as parseProgram] (node_modules/@babel/parser/src/parser/statement.ts:229:10)
      at Parser.parseProgram [as parseTopLevel] (node_modules/@babel/parser/src/parser/statement.ts:203:25)
      at Parser.parseTopLevel [as parse] (node_modules/@babel/parser/src/parser/index.ts:83:25)
      at parse (node_modules/@babel/parser/src/index.ts:86:38)
      at parser (node_modules/@babel/core/src/parser/index.ts:29:19)
          at parser.next (<anonymous>)
      at normalizeFile (node_modules/@babel/core/src/transformation/normalize-file.ts:49:24)
          at normalizeFile.next (<anonymous>)
      at run (node_modules/@babel/core/src/transformation/index.ts:41:36)
          at run.next (<anonymous>)
      at transform (node_modules/@babel/core/src/transform.ts:29:20)
          at transform.next (<anonymous>)
      at evaluateSync (node_modules/gensync/index.js:251:28)
      at sync (node_modules/gensync/index.js:89:14)
      at fn (node_modules/@babel/core/src/errors/rewrite-stack-trace.ts:99:14)
      at transformSync (node_modules/@babel/core/src/transform.ts:66:52)
      at ScriptTransformer.transformSource (node_modules/@jest/transform/build/ScriptTransformer.js:545:31)
      at ScriptTransformer._transformAndBuildScript (node_modules/@jest/transform/build/ScriptTransformer.js:674:40)
      at ScriptTransformer.transform (node_modules/@jest/transform/build/ScriptTransformer.js:726:19)
Test Suites: 3 failed, 3 total
Tests:       0 total
Snapshots:   0 total
Time:        1.345 s
Ran all test suites.
Cleaning up project directory and file based variables
00:01
ERROR: Job failed: command terminated with exit code 1




```





```
unit_test:
  image: harbor.devlnk.net/stss/staging/sda/node@sha256:b4a5ac3818b26ca1eed11fc4ce739a9e4f6ec42c9778fa64c14e1e510c9dd035

  parallel:
    matrix:
      - SUB_PROJECT_PATH: "web"

  variables:
    NODE_OPTIONS: "--use-system-ca"

  script:
    - curl -fsSL http://config.devlnk.net/scripts/install-certs.sh -o /tmp/install-certs.sh
    - sh /tmp/install-certs.sh
    - cd "$SUB_PROJECT_PATH"
    - npm config set registry https://artifactory.devlnk.net/artifactory/api/npm/npm-remote/
    - npm install --save-dev jest
    - npm test



```

















```
ARG NODE_IMAGE=harbor.devlnk.net/stss/staging/sda/node@sha256:b4a5ac3818b26ca1eed11fc4ce739a9e4f6ec42c9778fa64c14e1e510c9dd035
ARG NGINX_IMAGE=harbor.devlnk.net/stss/ironbank/nginx@sha256:2830a206681147c0598ce4cd2c0fa6d1f984d5ad25904916e3e4935f20622efc
FROM ${NODE_IMAGE} AS builder

RUN curl -sSl http://config.devlnk.net/scripts/install-certs.sh | sh
ENV NODE_OPTIONS="--use-system-ca"

COPY . /app
WORKDIR /app

ENV NODE_ENV=development
RUN npm config set registry https://artifactory.devlnk.net/artifactory/api/npm/npm-remote/
RUN npm ci --verbose

ARG VITE_CUBE_API_URL="/api/v1"
ARG VITE_BASE_PATH="/SDA_TEST"

ENV VITE_CUBE_API_URL=$VITE_CUBE_API_URL
ENV VITE_BASE_PATH=$VITE_BASE_PATH

RUN npm run build

# Get nginx + libs from debian
FROM ${NGINX_IMAGE}

COPY nginx.conf /etc/nginx/nginx.conf

COPY --from=builder /app/dist /usr/share/nginx/html

USER nginx

EXPOSE 8080





```





```


#!/bin/bash

# SDA Development Script

set -e

RED=$'\033[0;31m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[1;33m'
CYAN=$'\033[0;36m'
NC=$'\033[0m'

print_header() { echo -e "${CYAN}=== $1 ===${NC}"; }
print_success() { echo -e "${GREEN}✓ $1${NC}"; }
print_error() { echo -e "${RED}✗ $1${NC}"; }

# Detect container runtime: prefer podman, fall back to docker
detect_runtime() {
    if command -v podman-compose > /dev/null 2>&1 && command -v podman > /dev/null 2>&1; then
        COMPOSE="podman-compose"
        RUNTIME="podman"
    elif command -v docker > /dev/null 2>&1 && docker compose version > /dev/null 2>&1; then
        COMPOSE="docker compose"
        RUNTIME="docker"
    elif command -v docker-compose > /dev/null 2>&1; then
        COMPOSE="docker-compose"
        RUNTIME="docker"
    else
        print_error "No container runtime found. Install podman-compose or docker compose."
        exit 1
    fi
}

check_runtime() {
    detect_runtime
    if [ "$RUNTIME" = "docker" ] && ! docker info > /dev/null 2>&1; then
        print_error "Docker is not running."
        exit 1
    fi
}

show_help() {
    detect_runtime
    cat << EOF
${CYAN}SDA Development Script${NC} (using ${RUNTIME})

${YELLOW}Usage:${NC} ./dev.sh [command]

${YELLOW}Commands:${NC}
  ${GREEN}up${NC}               Start core services (postgres, cube-api, cube-worker, backend, web)
  ${GREEN}down${NC}             Stop all services
  ${GREEN}rebuild${NC}          Rebuild and restart all containers
  ${GREEN}rebuild-web${NC}      Rebuild only the web container
  ${GREEN}seed${NC}             Seed the database with test data
  ${GREEN}logs${NC} [service]   Tail logs (optionally for a specific service)
  ${GREEN}certs${NC}            Download the BAE certs (locally)
  ${GREEN}status${NC}           Show container status
  ${GREEN}help${NC}             Show this help message

${YELLOW}Profiles:${NC}
  pgadmin and metabase are available via:
    $COMPOSE --profile tools up -d

${YELLOW}Examples:${NC}
  ./dev.sh up              # Start core services
  ./dev.sh rebuild-web     # Rebuild just the web container
  ./dev.sh seed            # Seed database with test data
  ./dev.sh logs cube-api   # Tail cube-api service logs

EOF
}

cmd_up() {
    print_header "Starting Services"
    check_runtime
    $COMPOSE up -d
    print_success "Services started (runtime: ${RUNTIME})"
    $COMPOSE ps
}

cmd_down() {
    print_header "Stopping Services"
    check_runtime
    $COMPOSE down
    print_success "Services stopped"
}

cmd_rebuild() {
    print_header "Rebuilding All Containers"
    check_runtime
    $COMPOSE build
    $COMPOSE up -d
    print_success "All containers rebuilt and restarted"
    $COMPOSE ps
}

cmd_rebuild_web() {
    print_header "Rebuilding Web Container"
    check_runtime
    $COMPOSE build web
    $COMPOSE up -d web
    print_success "Web container rebuilt and restarted"
}

cmd_seed() {
    print_header "Seeding Database"
    check_runtime
    $COMPOSE --profile seed run --rm seed
    print_success "Database seeded"
}

cmd_logs() {
    check_runtime
    if [ -n "$1" ]; then
        $COMPOSE logs -f "$1"
    else
        $COMPOSE logs -f
    fi
}

cmd_certs() {
    CERT_DIR="${1:-./certs}"
    BASE_URL="http://pki.us.baesystems.com"
    CERTS="BAESystems-Inc-Root-01.pem BAESystems-Inc-Root-02.pem \
         BAESystems-Inc-Policy-01(1).pem BAESystems-Inc-Issuing-CA02.pem \
         BAESystems-Inc-Issuing-CA03.pem BAESystems-Inc-Issuing-CA04.pem"
    
    if command -v wget > /dev/null 2>&1; then
        _fetch() { wget -q -O "$1" "$2"; }
    elif command -v curl > /dev/null 2>&1; then
        _fetch() { curl -fsSL -o "$1" "$2"; }
    else
        echo "cmd_certs: neither wget nor curl available" >&2
        exit 1
    fi

    mkdir -p "$CERT_DIR"
    for cert in $CERTS; do
        echo "downloading $cert ..."
        _fetch "$CERT_DIR/$cert" "$BASE_URL/$cert" || {
            echo "cmd_certs: failed fetching $BASE_URL/$cert" >&2
            exit 1
        }
    done
    ls -la "$CERT_DIR"
    if ! ls "$CERT_DIR"/*.pem > /dev/null 2>&1; then
        echo "cmd_certs: no .pem files in $CERT_DIR after download" >&2
        exit 1
    fi
}

cmd_status() {
    check_runtime
    $COMPOSE ps
}

case "${1:-help}" in
    up)           cmd_up ;;
    down)         cmd_down ;;
    rebuild)      cmd_rebuild ;;
    rebuild-web)  cmd_rebuild_web ;;
    seed)         cmd_seed ;;
    logs)         cmd_logs "$2" ;;
    certs)        cmd_certs "$2" ;;
    status)       cmd_status ;;
    refresh)      cmd_down && cmd_up ;;
    help|--help|-h) show_help ;;
    *)
        print_error "Unknown command: $1"
        show_help
        exit 1
        ;;
esac





```
```
name: SDA

services:
  postgres:
    image: harbor.devlnk.net/docker.io/bitnamilegacy/postgresql:latest
    container_name: sda-postgres
    env_file: .env
    environment:
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
      POSTGRES_DB: ${POSTGRES_DB}
    ports:
      - "${POSTGRES_PORT}:5432"
    volumes:
      - postgres_data:/var/lib/postgresql
    networks:
      - sda-network
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER}"]
      interval: 10s
      timeout: 5s
      retries: 5

  pgadmin:
    image: dpage/pgadmin4:latest
    container_name: sda-pgadmin
    env_file: .env
    environment:
      PGADMIN_DEFAULT_EMAIL: ${PGADMIN_DEFAULT_EMAIL}
      PGADMIN_DEFAULT_PASSWORD: ${PGADMIN_DEFAULT_PASSWORD}
      PGADMIN_CONFIG_SERVER_MODE: 'False'
    ports:
      - "${PGADMIN_PORT}:80"
    volumes:
      - pgadmin_data:/var/lib/pgadmin
    networks:
      - sda-network
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    profiles:
      - tools

  metabase:
    image: metabase/metabase:latest
    container_name: sda-metabase
    env_file: .env
    environment:
      MB_DB_TYPE: postgres
      MB_DB_DBNAME: ${MB_DB_DBNAME}
      MB_DB_PORT: ${MB_DB_PORT}
      MB_DB_USER: ${MB_DB_USER}
      MB_DB_PASS: ${MB_DB_PASS}
      MB_DB_HOST: ${MB_DB_HOST}
    ports:
      - "${METABASE_PORT}:3000"
    volumes:
      - metabase_data:/metabase-data
    networks:
      - sda-network
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    profiles:
      - tools

  cube-playground:
    image: harbor.devlnk.net/stss/sda/docker.io/cubejs/cube:v1.6.62
    container_name: sda-cube-playground
    env_file: .env
    environment:
      - CUBEJS_DB_HOST=${CUBEJS_DB_HOST}
      - CUBEJS_DB_PORT=${CUBEJS_DB_PORT}
      - CUBEJS_DB_NAME=${CUBEJS_DB_NAME}
      - CUBEJS_DB_USER=${CUBEJS_DB_USER}
      - CUBEJS_DB_PASS=${CUBEJS_DB_PASS}
      - CUBEJS_DB_TYPE=${CUBEJS_DB_TYPE}
      - CUBEJS_API_SECRET=${CUBEJS_API_SECRET}
      - CUBEJS_DEV_MODE=true
      - CUBEJS_SCHEMA_PATH=model
      - CUBEJS_DB_QUERY_LIMIT=1000000000
    ports:
      - "4000:4000"
    volumes:
      - ./model:/cube/conf/model
    networks:
      - sda-network
    depends_on:
      postgres:
        condition: service_healthy
    profiles:
      - tools

  cubestore:
    image: harbor.devlnk.net/stss/sda/docker.io/cubejs/cubestore:v1.6.62
    container_name: sda-cubestore
    environment:
      # data dir and remote dir MUST point at DIFFERENT paths!!!
      # even on single node. Else Cube Store's truncates the rocksdb
      - CUBESTORE_DATA_DIR=/cube/data/local
      - CUBESTORE_REMOTE_DIR=/cube/data/remote
    volumes:
      - cubestore_data:/cube/data
    networks:
      - sda-network
    restart: unless-stopped

  cube-api:
    # build: !reset null
    image: harbor.devlnk.net/stss/sda/docker.io/cubejs/cube:v1.6.62
    container_name: sda-cube-api
    env_file: .env
    environment:
      - CUBEJS_DEV_MODE=${CUBEJS_DEV_MODE}
      - CUBEJS_CACHE_AND_QUEUE_DRIVER=${CUBEJS_CACHE_AND_QUEUE_DRIVER:-memory}
    volumes:
      - ./model:/cube/conf/model
    restart: unless-stopped
    networks:
      - sda-network

  cube-worker:
    # build: !reset null
    image: harbor.devlnk.net/stss/sda/docker.io/cubejs/cube:v1.6.62
    container_name: sda-cube-worker
    env_file: .env
    environment:
      - CUBEJS_DEV_MODE=false
      - CUBEJS_CACHE_AND_QUEUE_DRIVER=${CUBEJS_CACHE_AND_QUEUE_DRIVER:-memory}
      - CUBEJS_REFRESH_WORKER=true
    volumes:
      - ./model:/cube/conf/model
    restart: unless-stopped
    networks:
      - sda-network

  backend:
    build:
      context: ./backend
      dockerfile: Dockerfile
      additional_contexts:
        - certs=./certs
    container_name: sda-backend
    environment:
      - CUBE_API_URL=http://cube-api:4000
      - CUBEJS_API_SECRET=${CUBEJS_API_SECRET}
      - AUTH_MODE=${AUTH_MODE:-none}
      - PORT=3001
    ports:
      - "3001:3001"
    restart: unless-stopped
    networks:
      - sda-network
    depends_on:
      - cube-api

  web:
    build:
      context: ./web
      dockerfile: Dockerfile
      additional_contexts:
        - certs=./certs
    container_name: sda-web
    ports:
      - "${WEB_PORT}:8080"
    networks:
      - sda-network
    restart: unless-stopped
    depends_on:
      - backend

  seed:
    image: python:3.11-slim
    container_name: sda-seed
    working_dir: /app
    volumes:
      - ./dev/seed:/app
      - ./certs:/certs
    environment:
      - DB_HOST=postgres
      - DB_PORT=5432
      - DB_NAME=${POSTGRES_DB:-sda_db}
      - DB_USER=${POSTGRES_USER:-postgres}
      - DB_PASS=${POSTGRES_PASSWORD:-postgres}
      - SCALE_PRESET=${SCALE_PRESET:-}
      - TEST_RUNS=${TEST_RUNS:-}
      - MESSAGES_PER_RUN=${MESSAGES_PER_RUN:-}
      - ARRAY_SIZE=${ARRAY_SIZE:-}
      - ACTIVE_LINES=${ACTIVE_LINES:-}
      - DATE_SPAN_DAYS=${DATE_SPAN_DAYS:-}
    networks:
      - sda-network
    depends_on:
      postgres:
        condition: service_healthy
    command: >
      sh -c "
        cat /certs/*.crt /certs/*.pem >> /etc/ssl/certs/ca-certificates.crt 2>/dev/null;
        export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt &&
        export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt &&
        pip install psycopg2-binary &&
        python gen_data.py
      "
    profiles:
      - seed

volumes:
  postgres_data:
    driver: local
  pgadmin_data:
    driver: local
  metabase_data:
    driver: local
  cubestore_data:
    driver: local

networks:
  sda-network:
    driver: bridge




```





```


italy correlation ID: 01M9BFXN9CE398K4E9PD2E1C9Q
Fetching changes with git depth set to 500...
Initialized empty Git repository in /builds/es/stss/tools/sda/stss_sda/.git/
Created fresh repository.
Checking out 17047bc8 as detached HEAD (ref is refs/merge-requests/5/head)...
Skipping Git submodules setup
Executing "step_script" stage of the job script
$ echo -e "${DOCS_MESSAGE} ${RSF_DOCS_URL}/jobs/pre"
[INFO]: Documentation for the RSF initialize pipeline job can be found at https://resilient-software-factory.gitlab-pages.devlnk.net/pipeline-templates/latest/jobs/pre
$ echo -e "${LOG_INFO} Skipping custom before_script block"
[INFO]: Skipping custom before_script block
$ # Pipeline template variable check # collapsed multi-line command
[INFO]: Validating pipeline-templates variables
00:00
[INFO]: PIPELINE_TEMPLATES_REPO_URL="gitlab.devlnk.net/resilient-software-factory/pipeline-templates" 
[INFO]: LOAD_SCRIPTS_BRANCH=master
$ # Load Scripts and Vulnerability Whitelist # collapsed multi-line command
[INFO]: Loading scripts and Vulnerability Whitelist
00:02
/builds/es/stss/tools/sda/stss_sda/ci-artifacts/pipeline_templates /builds/es/stss/tools/sda/stss_sda
On branch master
Your branch is up to date with 'origin/master'.
nothing to commit, working tree clean
[INFO]: Using pipeline-templates ref Commit SHA: 7fedd9d 7fedd9dbef756f6034863c5e3145379c9a0cad56 [grafted, HEAD -> master, tag: 5.62.1, origin/master] for load scripts
$ popd # collapsed multi-line command
/builds/es/stss/tools/sda/stss_sda
[INFO]: Loaded pipeline-templates specific vulnerability whitelist
$ echo -e "${LOG_INFO} Cleaning the RELEASE_BRANCH_REGEX variable for bash" # collapsed multi-line command
[INFO]: Cleaning the RELEASE_BRANCH_REGEX variable for bash
[INFO]: RELEASE_BRANCH_REGEX_BASH=^master
$ download_securefile() { # collapsed multi-line command
DEPRECATION WARNING: The environment variable DEBUG has been deprecated and will be removed in future releases. Use GLAB_DEBUG instead.
✓ Logged in as project_14237_bot_7aa6a2c9018e9f58ce9bca068d26e441
✓ Stored your credentials in the configuration file.
What's new in glab v1.124.0
  Run: glab whatsnew
[INFO]: npe.p12 not detected in project Secure Files... skipping npe.p12 download
$ # Pipeline Variable Check # collapsed multi-line command
[INFO]: Running variable check
00:00
[INFO]: PIPELINE_TEMPLATES_ENV_NAME=u-vc3
[INFO]: Using pipeline-templates environment config file globals/environments/u-vc3.yml
[INFO]: ARTIFACT_PROXY=https://artifactory.devlnk.net/artifactory
[INFO]: CONTAINER_PROXY=artifactory.devlnk.net
[INFO]: CI_PIPELINE_SOURCE=merge_request_event
[INFO]: CI_PROJECT_CLASSIFICATION_LABEL="UNCLASSIFIED" 
[INFO]: CUSTOM_REGISTRY="artifactory.devlnk.net/rsf" 
[WARNING]: Missing FORTIFY_TOKEN variable, disabling Fortify job
[INFO]: FORTIFY_URL="https://crcg-fort.devlnk.net/ssc" 
[WARNING]: Missing Fortify SSC_PROJECT and/or SSC_VERSION variable(s), disabling Fortify SCC upload and GitLab security report export
[INFO]: CI_DEPLOY_USER="[MASKED]" is 'Deploy-Token' name
[INFO]: RELEASE_REGISTRY="harbor.devlnk.net" 
[WARNING]: Missing SONARQUBE_TOKEN variable, disabling sonarqube job
[INFO]: SONARQUBE_URL="https://sonarqube.devlnk.net" 
[INFO]: The INTERMEDIATE_REGISTRY variable has been overridden.
[INFO]: The INTERMEDIATE_REGISTRY_USER variable has been overridden.
[INFO]: The INTERMEDIATE_REGISTRY_PASSWORD variable has been overridden.
$ if [[ "${PIPELINE_TOKEN_CHECK_DISABLED}" == "false" ]]; then # collapsed multi-line command
[INFO]: Token validation check disabled
00:04
$ # Protects Release Branch # collapsed multi-line command
[INFO]: Not on a release branch
$ # Processing expected next release version # collapsed multi-line command
[INFO]: Processing next expected release version
00:01
From https://gitlab.devlnk.net/es/stss/tools/sda/stss_sda
 * [new branch]      andrew-working      -> origin/andrew-working
 * [new branch]      demo-hotfixes       -> origin/demo-hotfixes
 * [new branch]      frontend-rename     -> origin/frontend-rename
 * [new branch]      latest-compose-test -> origin/latest-compose-test
 * [new branch]      master              -> origin/master
 * [new branch]      mizan-init-task     -> origin/mizan-init-task
 * [new branch]      pipeline_fix        -> origin/pipeline_fix
 * [new tag]         0.0.2-rc.17         -> 0.0.2-rc.17
 * [new tag]         0.0.2-rc.18         -> 0.0.2-rc.18
0.0.1
0.0.2-rc.1
0.0.2-rc.10
0.0.2-rc.12
0.0.2-rc.14
0.0.2-rc.17
0.0.2-rc.18
0.0.2-rc.3
0.0.2-rc.4
0.0.2-rc.6
0.0.2-rc.8
0.0.2-rc.9
[INFO]: Current Git Tag = 0.0.2-rc.14 : Number of commits since Tag = 39
[INFO]: Most recent commit : 17047bc updated the gitlab-ci.yml for unit-test-2
[INFO]: Creating file: ci-artifacts/pipeline.env
[INFO]: Currently working from non default branch: 
[INFO]: Current version is a release candidate. Incrementing number of commits to create the next release candidate tag
[INFO]: Adding release candidate postfix to release version: 0.0.2-rc.53
$ printf "\e[0Ksection_start:%s:topic_update[collapsed=false]\r\e[0K${LOG_INFO} Project Topic/Pipeline-utilization Check\n" "$(date +%s)"
[INFO]: Project Topic/Pipeline-utilization Check
00:00
$ ${SCRIPTS_DIR}/pre/pipeline-utilization.sh
[INFO]: Listing existing project topics:
rsf-pipeline,rsf-template-container
[INFO]: All expected project topics are present, skipping topic update
$ printf "\e[0Ksection_end:%s:topic_update\r\e[0K\n" "$(date +%s)"
Running after_script
00:01
Running after script...
$ cat ${PREPROCESS_ENV_PATH}
CURRENT_VERSION=0.0.2-rc.14
RELEASE_TYPE=releaseCandidate
RELEASE_VERSION=0.0.2-rc.53
PYTHON_RELEASE_VERSION=0.0.2-rc.53
PIPELINE_VERSIONING=false
Uploading artifacts for successful job
00:05
Uploading artifacts...
ci-artifacts/scripts: found 127 matching artifact files and directories 
WARNING: ci-artifacts/ctf: no matching files. Ensure that the artifact path is relative to the working directory (/builds/es/stss/tools/sda/stss_sda) 
ci-artifacts/pipeline.env: found 1 matching artifact files and directories 
ci-artifacts/whitelist: found 2 matching artifact files and directories 
ci-artifacts/pipeline-templates-version: found 1 matching artifact files and directories 
WARNING: ci-artifacts/securefiles/: no matching files. Ensure that the artifact path is relative to the working directory (/builds/es/stss/tools/sda/stss_sda) 
ci-artifacts/scripts/pre/: excluded 1 files        
Uploading artifacts as "archive" to coordinator... 201 Created  correlation_id=01M9BGESZR5Y9AF6WG1D7B3P61 id=9340554 status=201 token=6a_BbfPZH
Uploading artifacts...
ci-artifacts/pipeline.env: found 1 matching artifact files and directories 
Uploading artifacts as "dotenv" to coordinator... 201 Created  correlation_id=01M9BGEWSQGF36YYZBQ8CRE6H1 id=9340554 status=201 token=6a_BbfPZH
Cleaning up project directory and file based variables
00:00
Job succeeded







```





```
Running with gitlab-runner 19.4.4 (6645df77)
  on pe-gpu-runner-vcsa-west-01-instance_pe-gpu-runner-vcsa-west-01 QlreFvpOs, system ID: r_pgJAfTLr8FuQ
  UUID: 01a25640-a6fe-7101-9ad8-34ad7f662552
  feature flags: FF_PRINT_POD_EVENTS:true, FF_LOG_IMAGES_CONFIGURED_FOR_JOB:true, FF_TIMESTAMPS:false, FF_GIT_URLS_WITHOUT_TOKENS:true, FF_EXPORT_HIGH_CARDINALITY_METRICS:true
Resolving secrets
Preparing the "kubernetes" executor
00:00
Using Kubernetes namespace: pe-gpu-runner-vcsa-west-01-instance
Using Kubernetes executor with image node:20-bookworm ...
Using attach strategy to execute scripts...
Using effective pull policy of [Always] for container build
Using effective pull policy of [Always] for container helper
Using effective pull policy of [Always] for container init-permissions
Preparing environment
00:11
Using FF_USE_POD_ACTIVE_DEADLINE_SECONDS, the Pod activeDeadlineSeconds will be set to the job timeout: 1h0m0s...
Subscribing to Kubernetes Pod events...
Type     Reason      Message
Normal   Scheduled   Successfully assigned pe-gpu-runner-vcsa-west-01-instance/runner-qlrefvpos-project-14237-concurrent-0-hwg4s21w to pe-gpu-runner-vcsa-west-01
Normal   Pulling   Pulling image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4"
Normal   Pulled   Successfully pulled image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4" in 24ms (24ms including waiting). Image size: 41090340 bytes.
Normal   Created   Created container: init-permissions
Normal   Started   Started container init-permissions
Normal   Pulling   Pulling image "node:20-bookworm"
Normal   Pulled   Successfully pulled image "node:20-bookworm" in 2.678s (2.678s including waiting). Image size: 398366825 bytes.
Normal   Created   Created container: build
Normal   Started   Started container build
Normal   Pulling   Pulling image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4"
Normal   Pulled   Successfully pulled image "artifactory.devlnk.net/rsf/gitlab/gitlab-runner/gitlab-runner-helper:19.4.4" in 22ms (22ms including waiting). Image size: 41090340 bytes.
Normal   Created   Created container: helper
Normal   Started   Started container helper
Running on runner-qlrefvpos-project-14237-concurrent-0-hwg4s21w via pe-gpu-runner-vcsa-west-01-instance-gitlab-runner-7b558db8wg7sn...
Getting source from Git repository
00:02
Gitaly correlation ID: 01M9BGFNPH7FRRBEAF1YJW9E3D
Fetching changes with git depth set to 20...
Initialized empty Git repository in /builds/es/stss/tools/sda/stss_sda/.git/
Created fresh repository.
Checking out 17047bc8 as detached HEAD (ref is refs/merge-requests/5/head)...
Skipping Git submodules setup
Downloading artifacts
00:01
Downloading artifacts for initialize pipeline (9340554)...
Direct download from api.us-west-1.object.storage.devlnk.net  correlation_id=01M9BGG2EQZFVYYM9TGVYAMSB5 id=9340554 status=302 token=6a_Zyxp4j
Downloading artifacts from coordinator... ok        correlation_id=01M9BGG2EQZFVYYM9TGVYAMSB5 id=9340554 status=302 token=6a_Zyxp4j
Executing "step_script" stage of the job script
00:07
$ apt-get update
Get:1 http://deb.debian.org/debian bookworm InRelease [151 kB]
Get:2 http://deb.debian.org/debian bookworm-updates InRelease [55.4 kB]
Get:3 http://deb.debian.org/debian-security bookworm-security InRelease [34.8 kB]
Get:4 http://deb.debian.org/debian bookworm/main amd64 Packages [8790 kB]
Get:5 http://deb.debian.org/debian bookworm-updates/main amd64 Packages [6924 B]
Get:6 http://deb.debian.org/debian-security bookworm-security/main amd64 Packages [390 kB]
Fetched 9428 kB in 2s (5644 kB/s)
Reading package lists...
$ apt-get install -y ca-certificates
Reading package lists...
Building dependency tree...
Reading state information...
The following packages will be upgraded:
  ca-certificates
1 upgraded, 0 newly installed, 0 to remove and 125 not upgraded.
Need to get 161 kB of archives.
After this operation, 1024 B of additional disk space will be used.
Get:1 http://deb.debian.org/debian-security bookworm-security/main amd64 ca-certificates all 20250419~deb12u2 [161 kB]
debconf: delaying package configuration, since apt-utils is not installed
Fetched 161 kB in 0s (496 kB/s)
(Reading database ... 23258 files and directories currently installed.)
Preparing to unpack .../ca-certificates_20250419~deb12u2_all.deb ...
Unpacking ca-certificates (20250419~deb12u2) over (20230311+deb12u1) ...
Setting up ca-certificates (20250419~deb12u2) ...
Updating certificates in /etc/ssl/certs...
rehash: warning: skipping ca-certificates.crt,it does not contain exactly one certificate or CRL
21 added, 15 removed; done.
Processing triggers for ca-certificates (20250419~deb12u2) ...
Updating certificates in /etc/ssl/certs...
0 added, 0 removed; done.
Running hooks in /etc/ca-certificates/update.d...
done.
$ cp "$ARTIFACTORY_CA_CERT" /usr/local/share/ca-certificates/corporate-root-ca.crt
cp: cannot stat '': No such file or directory
Cleaning up project directory and file based variables
00:00
ERROR: Job failed: command terminated with exit code 1

```







### **Improvements and Advantages of the New&#x20;**`mat_aggregator`

I initially started with the existing `mat_aggregator`, which had a relatively rigid structure and limited configurability. Although it supported basic table creation, it was not flexible enough to handle more complex database schemas and relationships.

**Limitations of the Old&#x20;**`mat_aggregator`**:**

The old implementation followed a predefined hierarchy consisting of:

- **Top-level (Property) Table:** Stored the primary property information.
- **Root Table:** Represented the main data entity.
- **Child Tables:** Stored related or dependent data.

Although this structure allowed the application to create tables, it had several limitations:

1. The table structure was relatively rigid and difficult to customize.
2. Configuration options were limited and partially hardcoded.
3. There was no built-in mechanism to define or create primary keys (PKs).
4. It did not support configurable foreign key (FK) relationships between tables.
5. It did not support defining unique keys (UKs) through configuration.
6. Establishing relationships between tables required additional logic outside the table definition.
7. Extending the structure to support different database schemas was difficult.
8. The implementation was not sufficiently scalable for handling more complex table relationships.

### **Improvements in the New&#x20;**`mat_aggregator`

The new `mat_aggregator` has been redesigned with flexibility, configurability, and extensibility as its primary goals.

Instead of relying on multiple predefined table definitions (Property, Root, and Child), the new implementation uses **a single, unified table definition in&#x20;**`app.config`.

This configuration-driven approach allows the application to dynamically create tables and establish their database constraints and relationships based entirely on the configuration.

**Key Advantages:**

1\. **Unified Table Definition:** Uses a single, consistent table definition for all tables, eliminating the need for separate Property, Root, and Child table structures.

2\. **Configuration-Driven Architecture:** Table structures, columns, constraints, and relationships are defined in `app.config`, reducing hardcoded logic.

3\. **Dynamic Table Creation:** Automatically creates database tables based on the configured definitions.

4\. **Primary Key (PK) Support:** Supports defining and automatically creating primary keys for individual tables.

5\. **Foreign Key (FK) Support:** Allows foreign key constraints to be configured to establish relationships between tables.

6\. **Unique Key (UK) Support:** Supports defining unique constraints on individual columns or combinations of columns.

7\. **Automatic Relationship Management:** Establishes relationships between tables based on the configured foreign key definitions.

8\. **Flexible Table Relationships:** Supports different table structures and relationships without requiring changes to the underlying aggregation logic.

9\. **Reduced Hardcoding:** Moves table-specific definitions and relationship logic into configuration, making the implementation easier to maintain.

10\. **Improved Extensibility:** New tables, columns, and relationships can be introduced by updating the configuration rather than modifying the core aggregation code.

11\. **Better Maintainability:** Separates database schema definitions from application logic, making the code cleaner and easier to maintain.

12\. **Improved Reusability:** The same aggregation logic can be reused across different table structures and database schemas.

13\. **Scalability:** Provides a more flexible foundation for supporting increasingly complex database structures and relationships.

### **Overall Summary**

The new `mat_aggregator` represents a significant architectural improvement over the previous implementation. The old version relied on a predefined Property–Root–Child hierarchy and offered limited control over database schema creation. The new version introduces a unified, configuration-driven architecture that gives us greater control over table definitions, primary keys, foreign keys, unique constraints, and table relationships.

**Most importantly, the new implementation separates the database schema definition from the aggregation logic.** This makes the solution more flexible, reusable, maintainable, and extensible. We can now define and create complex relational database structures through `app.config` without having to introduce table-specific logic into the aggregator itself.


---

### **Additional Testing, Flexibility, and Future Enhancements**

I also tested the new `mat_aggregator` with other top-level tables, such as `TestCaseProperties`. When all column definitions and unique key constraints are specified in `app.config`, the aggregator successfully creates the corresponding tables and imports the data accordingly.

However, the current implementation still requires column names and unique key definitions to be explicitly specified in `app.config`. Although this is more flexible than the previous implementation, we can make it even more dynamic.

**Potential Further Enhancements:**

1\. **Dynamic Column Discovery:** We could eliminate the need to define column names in `app.config`. If a table already exists in SQLite, the aggregator could automatically discover its column names and structure directly from the SQLite database.

2\. **Dynamic Unique Key Handling:** We could extend the implementation to identify existing unique key definitions or determine the appropriate constraints dynamically, further reducing configuration requirements.

3\. **SQLite-to-PostgreSQL Migration:** The same aggregator can be extended with additional functionality to import SQLite tables and their data directly into a PostgreSQL database. This would allow us to reuse the existing aggregation logic rather than developing a separate migration mechanism.

4\. **Configurable Database Targets:** We can further extend the architecture to support multiple database targets, including MSSQL and PostgreSQL, while reusing the same table definitions and aggregation logic wherever possible.

Ultimately, **how dynamic and flexible we make the aggregator depends on our requirements.** The current implementation already provides a significant improvement, but there is room to reduce hardcoded configuration and introduce automatic schema discovery.

### **Recommendation**

My recommendation is to maintain support for both MSSQL and PostgreSQL.

- **MSSQL:** Keep it as a backup database and retain the existing functionality.
- **PostgreSQL:** Use it as an additional database target and potentially make it the primary database going forward.

This approach gives us flexibility without immediately removing the existing MSSQL implementation. We can continue supporting both databases for now and, in the future, decide whether to retain both or move entirely to PostgreSQL based on project requirements.

This would provide a gradual transition with minimal disruption while keeping our options open for future development.

Additionally, I recommend optimizing the data integration approach in PostgreSQL. Rather than importing individual tables and having CUBE perform joins across multiple tables at query time, we can create pre-joined database views in PostgreSQL that combine the required data from multiple source tables.

This approach offers several advantages:
- Simpler CUBE implementation: CUBE can query the pre-joined views directly without having to define and maintain additional join relationships.
- Improved query performance: PostgreSQL can handle the joins at the database level, reducing the complexity of queries generated by CUBE.
- Reduced development effort: We avoid duplicating join logic and relationships within the CUBE data models.
- Centralized data logic: Join conditions and relationships are maintained in PostgreSQL, making the data layer easier to manage and maintain.
- Better scalability: We can optimize the PostgreSQL views and underlying indexes as data volume and query complexity increase.
This approach gives us flexibility without immediately removing the existing MSSQL implementation. We can continue supporting both databases for now and, in the future, decide whether to retain both or move entirely to PostgreSQL based on project requirements.

Overall, this provides a gradual transition with minimal disruption while simplifying the CUBE data models, reducing development overhead, and potentially improving query performance.

One technical consideration: If the pre-joined datasets become large or query performance becomes critical, we should also evaluate PostgreSQL materialized views, which can store precomputed join results rather than executing the joins every time.


---

Yes. There are several ways to significantly improve the performance of your `mat_aggregator` when inserting data into MSSQL.

I suspect your current implementation is spending considerable time checking whether each row already exists before inserting it. If you are executing individual SQL statements for every row and relying on primary key, foreign key, and unique constraints, the overhead can become substantial.

**My recommendation is to move from row-by-row insertion to batch-based insertion, while allowing SQL Server to enforce data integrity.**

You do not need to sacrifice duplicate protection or relational integrity to improve performance.

## **1. Why the current implementation may be slow**

For example, suppose you have 100,000 records to insert into a table.

Your current implementation might be doing something like this:

```
SELECT COUNT(*)
FROM TestCaseProperties
WHERE PropertyName = @PropertyName
  AND TestRunID = @TestRunID;

-- If not exists
INSERT INTO TestCaseProperties (...)
VALUES (...);
```

This means:

- Execute a SELECT for each row.
- Check whether the row already exists.
- Execute an INSERT if it does not.
- Validate primary key and unique constraints.
- Validate foreign key constraints.

If you have multiple tables and thousands of rows per table, the number of database round trips becomes very large.

Also, SQL Server must maintain the indexes associated with primary keys and unique constraints.

## **2. Recommended performance improvements**

### **A. Use SQL Server Bulk Insert (**`SqlBulkCopy`**)**

Highest priority

Instead of inserting records individually, use the .NET `SqlBulkCopy` class.

It is designed to insert thousands or millions of records efficiently.

For example:

```
using (var bulkCopy = new SqlBulkCopy(connection))
{
    bulkCopy.DestinationTableName = "TestCaseProperties";
    bulkCopy.BatchSize = 5000;
    bulkCopy.BulkCopyTimeout = 300;

    bulkCopy.WriteToServer(dataTable);
}
```

**Advantages:**

- Inserts thousands of records in batches.
- Reduces database round trips.
- Avoids executing individual INSERT statements.
- Supports large datasets.
- Can significantly improve import performance.

One consideration: direct bulk copying into a destination table will not automatically skip duplicate records. If a unique constraint is violated, the batch can fail.

For your aggregator, I recommend using a staging-table approach.

### **B. Use staging tables and set-based insertion**

My recommended architecture

Instead of checking duplicates one record at a time, use a temporary or staging table.

The process would be:

**1. Read SQLite data**

Load records into a DataTable or equivalent structure

**2. Bulk insert into MSSQL staging table**

Use SqlBulkCopy, for example, 5,000 rows per batch

**3. Execute one set-based SQL operation**

Identify existing records and insert only new records

**4. Insert into destination table**

MSSQL enforces PK, FK and UK constraints

**5. Complete transaction and clean staging data**

For example, instead of checking each row individually:

```
INSERT INTO TestCaseProperties
(
    TestRunID,
    PropertyName,
    PropertyValue
)
SELECT
    S.TestRunID,
    S.PropertyName,
    S.PropertyValue
FROM Staging_TestCaseProperties S
WHERE NOT EXISTS
(
    SELECT 1
    FROM TestCaseProperties T
    WHERE T.TestRunID = S.TestRunID
      AND T.PropertyName = S.PropertyName
);
```

This checks for existing records using a single set-based operation rather than executing a separate SELECT for every record.

Keep the unique constraint on `(TestRunID, PropertyName)` as the final safeguard against duplicates, including concurrent imports.

### **C. Keep database constraints, but avoid unnecessary validation**

I would not recommend removing your primary keys, foreign keys, or unique constraints.

They are important for data integrity.

Instead:

| Constraint                    | Recommendation                           |
| ----------------------------- | ---------------------------------------- |
| Primary Key                   | Keep                                     |
| Foreign Key                   | Keep                                     |
| Unique Key                    | Keep                                     |
| Duplicate SELECT per row      | Eliminate                                |
| Individual INSERT per row     | Replace with batch insertion             |
| Relationship validation in C# | Minimize where SQL Server can enforce it |

SQL Server is optimized to enforce these constraints internally.

### **D. Insert tables in dependency order**

Since your aggregator supports relationships between tables, insert them in dependency order.

For example:

1. TestRun
2. TestCase
3. TestCaseProperties
4. TestRunProperties

Parent records should be inserted before child records when foreign key relationships require it.

This avoids unnecessary FK failures and retry operations.

### **E. Use transactions and configurable batch sizes**

Instead of committing every row individually, use transactions for a batch or a group of related operations.

For example:

- Batch size: 5,000 records.
- Bulk insert into staging.
- Execute set-based INSERT.
- Commit transaction.
- Continue with the next batch.

The ideal batch size depends on row width, indexes, transaction log capacity, and server resources. Benchmark 1,000, 5,000, and 10,000 rows.

## **3. What I recommend for your new&#x20;**`mat_aggregator`

I would extend your existing configuration-driven architecture rather than redesign the aggregator.

**Proposed architecture**

**SQLite Source**

Input

**Existing Aggregator**

- Read table definitions from `app.config`
- Read SQLite data
- Resolve table relationships

**New MSSQL Bulk Import Engine**

- Generate staging tables
- Execute SqlBulkCopy
- Perform set-based duplicate detection
- Insert new records

**MSSQL Destination**

- PK
- FK
- UK
- Referential integrity

I would also add a configuration option to choose the import strategy:

```
<Aggregator
    database="MSSQL"
    importMode="Bulk"
    batchSize="5000"
    duplicateHandling="Skip"
    useStagingTable="true" />
```

This is illustrative; you can adapt it to your existing `app.config` structure.

## **4. My implementation priorities**

| Priority | Enhancement                   | Expected benefit                    |
| -------- | ----------------------------- | ----------------------------------- |
| 1        | SqlBulkCopy                   | Fewer database round trips          |
| 2        | Staging tables                | Efficient bulk loading              |
| 3        | Set-based duplicate detection | Eliminate per-row SELECT            |
| 4        | Batch transactions            | Reduce transaction overhead         |
| 5        | Dependency ordering           | Avoid FK failures                   |
| 6        | Performance logging           | Identify slow tables and operations |

**One important consideration:** If the destination table is empty, you can potentially bulk-copy directly into it without duplicate checking, provided the source data is already validated. For existing tables, use staging and set-based insertion.

## **5. One question about your current implementation**

How are you currently inserting data into MSSQL?

**1. Current insertion method**

Individual INSERT statements using SqlCommand

DataTable with SqlBulkCopy

SqlDataAdapter / DataAdapter

Other / custom implementation

**2. How do you currently handle duplicates?**

SELECT before every INSERT

Attempt INSERT and catch unique constraint exceptions

Check duplicates in C# using collections

Rely on MSSQL constraints only

Combination of these approaches

Submit

Based on these answers, I can help redesign the MSSQL insertion engine while preserving your existing `app.config` definitions, PK/FK/UK generation, and table relationships.



---

```
include:
  - project: 'resilient-software-factory/pipeline-templates'
    file: 
      - 'templates/container.yml'

variables:
  # needed for closed area approvals
  RUN_CUSTOMER_SECURITY_JOBS: "true"
  RUN_SECONDARY_VALIDATION_JOBS: "true"
  RUN_RECOMMENDED_JOBS: "true"
  TESTS_DISABLED: "false"

  OSCAP_DISABLED: "false"
  CONTAINER_SCANNING_DISABLED: "false"
  STACKROX_DISABLED: "false"

  RELEASE_DISABLED: "false"
  RELEASE_BRANCH_REGEX: "/^master/"
  
  RELEASE_LATEST_TAG_DISABLED: "false"
  RELEASE_VERSION_TAG_DISABLED: "false"

  # build stages release area. Release stage copies out of here.
  # REGISTRY_PATH definition wins over INTERMEDIATE_REGISTRY_IMAGE
  # hence why it's specified in the subproject.
  INTERMEDIATE_REGISTRY: "harbor.devlnk.net"
  INTERMEDIATE_REGISTRY_USER: "${STSS_HARBOR_ROBOT_USER}"
  INTERMEDIATE_REGISTRY_PASSWORD: "${STSS_HARBOR_ROBOT_PASSWORD}"
  
  CONTEXT: "$CI_PROJECT_DIR"  
  SUB_PROJECT_PATHS: "web backend"

.sub_project_template:
  parallel:
    matrix:
      - SUB_PROJECT_PATH: "web" 
        DOCKERFILE: "Dockerfile"
        CONTEXT: "$CI_PROJECT_DIR/web"
        CONTAINER_BUILD_DISABLED: "false"
        BASE_IMAGE_TYPE: debian12-container
        # build stage release path (built images go here)
        REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/staging/sda/frontend"
        # release stage release path, takes form build stages release 
        # path and copies over to this path
        RELEASE_REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/sda/frontend"

      - SUB_PROJECT_PATH: "backend" 
        DOCKERFILE: "Dockerfile"
        CONTAINER_BUILD_DISABLED: "false"
        CONTEXT: "$CI_PROJECT_DIR/backend"
        BASE_IMAGE_TYPE: debian12-container
        RELEASE_REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/sda/backend"
        REGISTRY_PATH: "${RELEASE_REGISTRY}/stss/staging/sda/backend"
unit_test:
  image: node:20-bookworm

  parallel:
    matrix:
      - SUB_PROJECT_PATH: "web"

  script:
    - cd "$SUB_PROJECT_PATH"
    - node --version
    - npm --version
    - npm ci --cafile "$ARTIFACTORY_CA_CERT"
    - npm test
```

```
script:
  - apt-get update
  - apt-get install -y ca-certificates
  - cp "$ARTIFACTORY_CA_CERT" /usr/local/share/ca-certificates/corporate-root-ca.crt
  - update-ca-certificates
  - cd "$SUB_PROJECT_PATH"
  - npm ci
  - npm test

```
