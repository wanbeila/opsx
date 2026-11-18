// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package api

import (
	"io"
	"net/http"
)

// openAPIHandler serves GET /api/v1/openapi.json: the hand-maintained
// OpenAPI 3.0 document describing the management API. M1 keeps the spec
// as a literal instead of pulling in the swag toolchain; the endpoint
// count is small enough to maintain by hand. The route is registered
// outside the authenticated group, so the documentation is public.
func openAPIHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, openAPISpec)
}

// openAPISpec is the OpenAPI 3.0 document of the management REST API.
// Keep it in sync with router.go and the handler request/response shapes.
const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "opsx Management API",
    "description": "opsx 控制面管理 REST API（M1）。除登录、首次初始化和本文档端点外，所有接口都需要 opsx_session 会话 Cookie；变更类请求（POST/DELETE）还需要 X-CSRF-Token 头与 _csrf Cookie 的双提交校验。错误响应统一为 {\"error\": \"...\"}。",
    "version": "1.0.0",
    "license": {
      "name": "Apache-2.0",
      "url": "https://www.apache.org/licenses/LICENSE-2.0"
    }
  },
  "servers": [
    {
      "url": "/",
      "description": "opsx 控制面"
    }
  ],
  "tags": [
    { "name": "auth", "description": "登录与会话" },
    { "name": "nodes", "description": "被管节点" },
    { "name": "tokens", "description": "agent 接入令牌" },
    { "name": "tasks", "description": "任务编排" },
    { "name": "baseline", "description": "服务器基线应用" },
    { "name": "packages", "description": "安装包导入与查询" },
    { "name": "deployments", "description": "部署实例管理（创建/部署/升级/回滚/预览）" },
    { "name": "config-groups", "description": "共享配置组（CRUD + 应用重部署）" },
    { "name": "external-services", "description": "外部服务（登记校验/健康复查/建库脚本）" },
    { "name": "site-secrets", "description": "站点密钥元数据与轮换（永不返回值）" },
    { "name": "artifacts", "description": "制品元数据（下载走 mTLS 端点）" },
    { "name": "trusted-keys", "description": "包签名受信公钥" },
    { "name": "metrics", "description": "PromQL 指标查询" },
    { "name": "audit", "description": "审计日志" },
    { "name": "init", "description": "首次启动初始化" },
    { "name": "docs", "description": "API 文档" }
  ],
  "security": [
    { "sessionCookie": [] }
  ],
  "paths": {
    "/api/v1/auth/login": {
      "post": {
        "tags": ["auth"],
        "summary": "登录",
        "description": "校验用户名/密码，成功后销毁旧会话并下发新的会话 Cookie 与 CSRF Cookie。15 分钟内连续失败 5 次将临时锁定账号（429）。无需认证与 CSRF。",
        "operationId": "login",
        "security": [],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/LoginRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "登录成功",
            "headers": {
              "Set-Cookie": {
                "description": "下发 opsx_session 会话 Cookie 与 _csrf Cookie",
                "schema": { "type": "string" }
              }
            },
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/LoginResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "429": {
            "description": "登录失败次数过多，账号临时锁定",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/auth/logout": {
      "post": {
        "tags": ["auth"],
        "summary": "退出登录",
        "description": "销毁当前会话并清除 Cookie；幂等，会话已失效时仍返回成功。",
        "operationId": "logout",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "会话已销毁" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/auth/me": {
      "get": {
        "tags": ["auth"],
        "summary": "当前用户",
        "description": "返回当前会话对应的用户名与角色。",
        "operationId": "getCurrentUser",
        "responses": {
          "200": {
            "description": "当前用户信息",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/User" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/nodes": {
      "get": {
        "tags": ["nodes"],
        "summary": "节点列表",
        "description": "返回全部节点，按 id 排序；可选 status/group 参数按精确匹配过滤。",
        "operationId": "listNodes",
        "parameters": [
          {
            "name": "status",
            "in": "query",
            "required": false,
            "description": "按节点状态精确过滤",
            "schema": { "type": "string" }
          },
          {
            "name": "group",
            "in": "query",
            "required": false,
            "description": "按分组精确过滤",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "节点列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/NodeList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/nodes/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "节点 ID",
          "schema": { "type": "string" }
        }
      ],
      "get": {
        "tags": ["nodes"],
        "summary": "节点详情",
        "description": "返回节点的主机身份、在线状态与 agent 版本等信息。",
        "operationId": "getNode",
        "responses": {
          "200": {
            "description": "节点详情",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Node" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      },
      "delete": {
        "tags": ["nodes"],
        "summary": "删除节点",
        "description": "删除节点并加入黑名单，防止其静默重新接入；reason 记录在黑名单条目上。",
        "operationId": "deleteNode",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "reason",
            "in": "query",
            "required": false,
            "description": "删除原因，记录到黑名单条目",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "节点已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/nodes/{id}/logs": {
      "get": {
        "tags": ["nodes"],
        "summary": "节点实时日志（SSE）",
        "description": "以 Server-Sent Events 转发节点 agent 的 TailLogs 日志流，控制面不存储日志。source=journald 时 unit 必填且必须带 opsx- 前缀；source=container 时 container 必填。tail 默认 100，follow 默认 true（follow=false 时输出历史后正常结束）。每条日志为一个 data 事件，载荷为 LogLine JSON；流错误（非 EOF）以 event: error 事件结束后关闭。客户端断开连接即取消 agent 侧日志子进程。节点离线/无会话返回 503；未配置会话注册表返回 501。GET 请求豁免 CSRF。",
        "operationId": "streamNodeLogs",
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "节点 ID",
            "schema": { "type": "string" }
          },
          {
            "name": "source",
            "in": "query",
            "required": true,
            "description": "日志源",
            "schema": { "type": "string", "enum": ["journald", "container"] }
          },
          {
            "name": "unit",
            "in": "query",
            "required": false,
            "description": "journald unit 名（source=journald 时必填，必须带 opsx- 前缀）",
            "schema": { "type": "string" }
          },
          {
            "name": "container",
            "in": "query",
            "required": false,
            "description": "容器名称或 ID（source=container 时必填）",
            "schema": { "type": "string" }
          },
          {
            "name": "tail",
            "in": "query",
            "required": false,
            "description": "初始历史行数，默认 100",
            "schema": { "type": "integer", "format": "int64", "minimum": 1, "default": 100 }
          },
          {
            "name": "follow",
            "in": "query",
            "required": false,
            "description": "是否持续跟随，默认 true",
            "schema": { "type": "boolean", "default": true }
          }
        ],
        "responses": {
          "200": {
            "description": "SSE 日志流：每条日志为 data: <LogLine JSON> 事件；流错误以 event: error 事件结束",
            "content": {
              "text/event-stream": {
                "schema": { "$ref": "#/components/schemas/LogLine" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置会话注册表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "503": {
            "description": "节点离线或日志流无法建立",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/tokens": {
      "post": {
        "tags": ["tokens"],
        "summary": "创建接入令牌",
        "description": "创建绑定分组的一次性 agent 接入令牌，同时返回控制面 CA 指纹。未配置接入服务时返回 501。",
        "operationId": "createToken",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/CreateTokenRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "令牌创建成功",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/CreateTokenResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置接入服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "get": {
        "tags": ["tokens"],
        "summary": "令牌列表",
        "description": "返回全部接入令牌（最新优先），不含密钥材料。",
        "operationId": "listTokens",
        "responses": {
          "200": {
            "description": "令牌列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/TokenList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/tokens/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "令牌 ID（不含密钥部分）",
          "schema": { "type": "string" }
        }
      ],
      "delete": {
        "tags": ["tokens"],
        "summary": "删除接入令牌",
        "description": "删除未使用的接入令牌；已使用的令牌作为接入历史保留，返回 409。",
        "operationId": "deleteToken",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "令牌已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "令牌已被使用，不可删除",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/tasks": {
      "post": {
        "tags": ["tasks"],
        "summary": "创建任务",
        "description": "为指定节点创建 pending 任务，节点在线时立即下发。同一 (node_id, instance) 同时只允许一个 pending/running 任务，instance 为空时按节点级加锁。未配置任务服务时返回 501。",
        "operationId": "createTask",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/CreateTaskRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "任务已创建",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/TaskResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": {
            "description": "节点不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "409": {
            "description": "同一 (node_id, instance) 已有活跃任务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "get": {
        "tags": ["tasks"],
        "summary": "任务列表",
        "description": "返回全部任务（最新优先）；可选 node_id/status 参数按精确匹配过滤。未配置任务服务时返回 501。",
        "operationId": "listTasks",
        "parameters": [
          {
            "name": "node_id",
            "in": "query",
            "required": false,
            "description": "按节点 ID 精确过滤",
            "schema": { "type": "string" }
          },
          {
            "name": "status",
            "in": "query",
            "required": false,
            "description": "按任务状态精确过滤",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "任务列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/TaskList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/tasks/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "任务 ID",
          "schema": { "type": "string" }
        }
      ],
      "get": {
        "tags": ["tasks"],
        "summary": "任务详情",
        "description": "返回任务及其事件列表（按 seq 升序）。未配置任务服务时返回 501。",
        "operationId": "getTask",
        "responses": {
          "200": {
            "description": "任务详情与事件",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/TaskDetail" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/tasks/{id}/cancel": {
      "post": {
        "tags": ["tasks"],
        "summary": "取消任务",
        "description": "节点在线时通知 agent 取消任务；离线时直接置为 cancelled。已终态的任务取消为幂等操作。未配置任务服务时返回 501。",
        "operationId": "cancelTask",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "任务 ID",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "任务已取消" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/baseline/apply": {
      "post": {
        "tags": ["baseline"],
        "summary": "应用服务器基线",
        "description": "读取内置基线包 server-baseline-1.0.0-1，将请求 params 合并到参数默认值后构造基线步骤序列（hostname.set → time.sync → user.create → sysctl.set ×N → ulimit.set soft/hard nofile → swap.off → firewall.open → selinux.check → disk.identify；dry_run=true 时只含 selinux.check 与 disk.identify 两个只读步骤），以固定 instance=baseline 创建任务并先执行包预检（时钟偏差等）。预检失败时任务记为 failed 并附 task_failed 事件，响应仍返回 task_id 与 error 供查询。同一节点已有活跃基线任务返回 409；节点不存在返回 404。未配置任务服务时返回 501。",
        "operationId": "applyBaseline",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/BaselineApplyRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "基线任务已创建（预检失败时 status 为 failed 并附 error）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/BaselineApplyResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": {
            "description": "节点不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "409": {
            "description": "该节点已有活跃的基线任务（instance=baseline 锁）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/baseline/params": {
      "get": {
        "tags": ["baseline"],
        "summary": "基线参数与最近任务",
        "description": "返回内置基线包的元数据、params schema 与默认值，以及该节点最近一个 instance=baseline 任务的状态摘要（无基线任务时为 null）。未配置任务服务时返回 501。",
        "operationId": "getBaselineParams",
        "parameters": [
          {
            "name": "node_id",
            "in": "query",
            "required": true,
            "description": "节点 ID",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "基线参数 schema、默认值与最近基线任务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/BaselineParamsResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": {
            "description": "节点不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/packages": {
      "get": {
        "tags": ["packages"],
        "summary": "安装包列表",
        "description": "返回全部已导入的安装包，按 name/version/revision 排序。",
        "operationId": "listPackages",
        "responses": {
          "200": {
            "description": "安装包列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PackageList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/packages/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "包 ID（name-version-revision）",
          "schema": { "type": "string" }
        }
      ],
      "get": {
        "tags": ["packages"],
        "summary": "安装包详情",
        "description": "返回包元数据及 package.yaml（manifest）与 artifacts.lock（lock）的 YAML 原文。",
        "operationId": "getPackage",
        "responses": {
          "200": {
            "description": "包详情与清单原文",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PackageDetail" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/packages/import": {
      "post": {
        "tags": ["packages"],
        "summary": "导入安装包",
        "description": "multipart 上传 .opsx 归档（archive 必填）与可选的分离签名文件（sig）。导入前完成解包安全检查、签名验证（受信公钥表）、清单/模板校验与 lock 制品在库检查；未签名包默认拒绝，含 scripts/ 的未签名包一律拒绝。重复导入同一包 ID 为替换。校验失败返回 400 及原因。未配置导入器时返回 501。",
        "operationId": "importPackage",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "multipart/form-data": {
              "schema": {
                "type": "object",
                "required": ["archive"],
                "properties": {
                  "archive": {
                    "type": "string",
                    "format": "binary",
                    "description": ".opsx 安装包归档（tar.gz），不超过 256 MiB"
                  },
                  "sig": {
                    "type": "string",
                    "format": "binary",
                    "description": "分离签名文件（JSON：v/key_id/sig），可选"
                  }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "导入成功",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PackageResponse" }
              }
            }
          },
          "400": {
            "description": "归档不安全、签名不受信、清单/模板校验失败或 lock 制品缺失等导入拒绝",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置包导入器",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/packages/deploy": {
      "post": {
        "tags": ["packages"],
        "summary": "批量部署安装包",
        "description": "读取包清单/锁/模板（内置包用内嵌模板，导入包用导入时存储的模板），按 node_ids 或 group 展开目标节点，每节点按其平台架构构造 systemd 步骤序列并经 CreateWithPreflight 创建一个任务（instance 缺省为包名，scope:instance 包必须显式指定）。单节点失败（节点不存在、平台不支持、制品缺失、实例锁冲突、预检失败/离线）记录在该节点结果中并继续其余节点；预检失败仍创建 failed 任务并返回 task_id 与 error。节点平台取自最近 facts，缺失时默认 linux/amd64 并在 note 中记录。响应恒为 200 加每节点结果；请求级错误（参数无效、包不存在、无目标节点）返回 4xx。未配置任务服务时返回 501。",
        "operationId": "deployPackage",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/DeployRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "每节点部署结果（含失败节点）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeployResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": {
            "description": "包不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置任务服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/packages/deploy/preview": {
      "post": {
        "tags": ["packages"],
        "summary": "部署预览",
        "description": "为单个节点渲染包的 systemd 部署步骤、文件内容与预检项（规格 6.6），不创建任务、不写任何状态。steps 为渲染后的步骤（args 为 JSON 对象），files 为渲染后的文件（path/content/mode），preflight 为按该节点渲染后的预检项。节点平台取自最近 facts，缺失时默认 linux/amd64 并在 note 中记录；平台不受包支持返回 400。包或节点不存在返回 404。",
        "operationId": "previewPackageDeploy",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/DeployPreviewRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "渲染后的步骤、文件与预检项",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeployPreviewResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": {
            "description": "包或节点不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/deployments": {
      "post": {
        "tags": ["deployments"],
        "summary": "创建部署实例",
        "description": "创建一个部署实例：把一个安装包绑定到一组目标节点（targets 为 {\"group\":...} 或 {\"nodes\":[...]}），runtime 为 systemd 或 compose，values 覆盖包参数默认值（secret 参数只写，响应掩码），bind 把包 requires 的依赖名绑定到已登记外部服务或已有部署实例（目标不存在返回 400），rollout 控制分批与失败容忍（缺省 batch=1、max_failures=0）。targets/values/bind/rollout 以 JSON 对象提交并原样存储，响应中渲染为解析后的 JSON 对象。重名返回 409，参数无效返回 400。未配置部署服务时返回 501。",
        "operationId": "createDeployment",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/CreateDeploymentRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "实例已创建（裸 record 对象，nodes 为空数组）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Deployment" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "同名部署实例已存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "get": {
        "tags": ["deployments"],
        "summary": "部署实例列表",
        "description": "返回全部部署实例（最新优先），每条含解析后的 targets/values/rollout JSON 对象与每节点滚动状态 nodes。未配置部署服务时返回 501。",
        "operationId": "listDeployments",
        "responses": {
          "200": {
            "description": "部署实例列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeploymentList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/deployments/{id}": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "部署实例 ID",
          "schema": { "type": "string" }
        }
      ],
      "get": {
        "tags": ["deployments"],
        "summary": "部署实例详情",
        "description": "返回裸 record 对象（无包装），含解析后的 targets/values/rollout 与每节点滚动状态 nodes（节点/当前版本/上一版本/状态/release 目录）。未知 ID 返回 404。未配置部署服务时返回 501。",
        "operationId": "getDeployment",
        "responses": {
          "200": {
            "description": "部署实例详情（含 nodes）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Deployment" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "delete": {
        "tags": ["deployments"],
        "summary": "删除部署实例",
        "description": "删除部署实例及其每节点状态；不触碰节点上已部署的 release。未知 ID 返回 404。未配置部署服务时返回 501。",
        "operationId": "deleteDeployment",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "实例已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/deployments/{id}/deploy": {
      "post": {
        "tags": ["deployments"],
        "summary": "初次部署",
        "description": "异步展开目标节点并按 rollout.batch 分批部署：每节点构造步骤序列、经包预检创建任务并轮询至终态，节点状态置为 running（记录包版本与 release 目录）或 failed；批内失败数超过 max_failures 时停止后续批次，剩余节点保持 pending。立即返回 202 {\"status\":\"deploying\"}，客户端轮询实例详情的 nodes 状态直至终态；滚动错误只记日志。未知 ID 返回 404。未配置部署服务时返回 501。",
        "operationId": "deployDeployment",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "部署实例 ID",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "202": {
            "description": "部署已开始（异步）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeploymentAccepted" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/deployments/{id}/upgrade": {
      "post": {
        "tags": ["deployments"],
        "summary": "升级部署实例",
        "description": "异步把实例升级到 package_id 指定的新包版本：每节点须已有运行中的 release，其当前版本/目录成为 previous；成功后节点运行新版本并记住旧版本供回滚，实例记录改绑新包。任务失败时按新包的 upgrade.rollback 策略处理：switch（缺省）自动切回 previous 并重启（节点 rolled_back），restore_required/none 停止待人工处理（节点 failed）。升级前先复核实例存储的 bind：目标不再是已登记外部服务或已有部署时同步返回 400。立即返回 202 {\"status\":\"upgrading\"}；缺少 package_id 返回 400，未知 ID 返回 404。未配置部署服务时返回 501。",
        "operationId": "upgradeDeployment",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "部署实例 ID",
            "schema": { "type": "string" }
          }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/UpgradeDeploymentRequest" }
            }
          }
        },
        "responses": {
          "202": {
            "description": "升级已开始（异步）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeploymentAccepted" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/deployments/{id}/rollback": {
      "post": {
        "tags": ["deployments"],
        "summary": "回滚部署实例",
        "description": "异步把每个目标节点切回其 previous release（release.switch + 重启 + 就绪等待），成功后节点 rolled_back，previous 提升为 current 并清空 previous 字段。没有任何节点记住 previous 版本/目录时同步返回 409；未知 ID 返回 404。立即返回 202 {\"status\":\"rolling_back\"}，客户端轮询 nodes 状态。P1 以实例当前包构造回滚步骤（跨包回滚边界留待 P3）。未配置部署服务时返回 501。",
        "operationId": "rollbackDeployment",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "部署实例 ID",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "202": {
            "description": "回滚已开始（异步）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeploymentAccepted" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "没有可回滚的 previous 版本",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/deployments/{id}/preview": {
      "get": {
        "tags": ["deployments"],
        "summary": "部署计划预览",
        "description": "只读投影把 package_id 部署到实例目标的计划：steps 为渲染后的步骤（args 为 JSON 对象），files 为渲染后的文件（path/content/mode），changes 为相对首个目标节点当前版本的变化描述（首次部署/升级/仅配置变更、新镜像、新文件/变更文件），preflight 为包声明的预检项。同版本预览跳过制品下发步骤（artifact.fetch/file.extract/docker.load）。不创建任务、不写任何状态。缺少 package_id 返回 400，实例或包不存在返回 404，包内容不适合部署返回 400。GET 请求豁免 CSRF。未配置部署服务时返回 501。",
        "operationId": "previewDeployment",
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "部署实例 ID",
            "schema": { "type": "string" }
          },
          {
            "name": "package_id",
            "in": "query",
            "required": true,
            "description": "预览目标包 ID（name-version-revision）",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "部署计划：步骤、渲染文件、变更列表与预检项",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/DeploymentPreviewResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": {
            "description": "部署实例或包不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/config-groups": {
      "get": {
        "tags": ["config-groups"],
        "summary": "配置组列表",
        "description": "返回全部共享配置组（按名称排序），schema（存储为 YAML）与 values（存储为 JSON）渲染为解析后的 JSON 对象。未配置配置服务时返回 501。",
        "operationId": "listConfigGroups",
        "responses": {
          "200": {
            "description": "配置组列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ConfigGroupList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置配置服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "post": {
        "tags": ["config-groups"],
        "summary": "创建配置组",
        "description": "创建共享配置组：name 仅限字母/数字/下划线（模板以 {{ .Config.<name>.<key> }} 引用），schema 为 JSON Schema 子集（YAML 字符串或 JSON 对象），values 须通过 schema 校验（未声明的键被拒绝）。重名返回 409，校验失败返回 400。未配置配置服务时返回 501。",
        "operationId": "createConfigGroup",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/SaveConfigGroupRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "配置组已创建（裸对象）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ConfigGroup" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "同名配置组已存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置配置服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/config-groups/{name}": {
      "parameters": [
        {
          "name": "name",
          "in": "path",
          "required": true,
          "description": "配置组名",
          "schema": { "type": "string" }
        }
      ],
      "get": {
        "tags": ["config-groups"],
        "summary": "配置组详情",
        "description": "返回裸配置组对象（schema/values 为解析后的 JSON 对象）。未知名称返回 404。未配置配置服务时返回 501。",
        "operationId": "getConfigGroup",
        "responses": {
          "200": {
            "description": "配置组详情",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ConfigGroup" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置配置服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "put": {
        "tags": ["config-groups"],
        "summary": "更新配置组",
        "description": "原地更新配置组的 schema/values（保留 created_at）；body 的 name 若存在必须与路径一致。更新后需调用 apply 才会重部署受影响的实例。未知名称返回 404，校验失败返回 400。未配置配置服务时返回 501。",
        "operationId": "updateConfigGroup",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/SaveConfigGroupRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "配置组已更新（裸对象）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ConfigGroup" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置配置服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "delete": {
        "tags": ["config-groups"],
        "summary": "删除配置组",
        "description": "删除配置组；引用它的部署在下次部署时因缺少配置组而失败（fail closed）。未知名称返回 404。未配置配置服务时返回 501。",
        "operationId": "deleteConfigGroup",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "配置组已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置配置服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/config-groups/{name}/apply": {
      "post": {
        "tags": ["config-groups"],
        "summary": "应用配置组",
        "description": "把配置组的当前 values 应用到所有引用它（包 uses）的部署：逐个异步重部署（配置-only 滚动），立即返回 202 {\"status\":\"applying\",\"affected\":[部署名]}，客户端轮询各实例 nodes 状态；滚动错误只记日志。未知名称返回 404。未配置配置服务或部署服务时返回 501。",
        "operationId": "applyConfigGroup",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "配置组名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "202": {
            "description": "应用已开始（异步重部署受影响实例）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ConfigGroupApplyAccepted" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置配置服务或部署服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/external-services": {
      "get": {
        "tags": ["external-services"],
        "summary": "外部服务列表",
        "description": "返回全部已登记外部服务（按名称排序）；outputs 中 secretRef 输出以 ****** 掩码，永不返回明文。未配置外部服务时返回 501。",
        "operationId": "listExternalServices",
        "responses": {
          "200": {
            "description": "外部服务列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ExternalServiceList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置外部服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "post": {
        "tags": ["external-services"],
        "summary": "登记外部服务",
        "description": "登记外部服务（平台不安装/升级/备份外部服务，D-26）：manifest 为 ExternalService YAML 原文，secrets 按输出名提供 secretRef 明文（只写）。先用明文校验（health.tcp TCP 探测；postgres 且声明 username/password/database 时另查库存在与 CONNECT/CREATE 权限），校验失败返回 400 {\"error\":...,\"check\":CheckResult} 且不封存不存储；通过后封存密钥（dep:ext:<name>:<output>）并仅以 secretRef 引用存储。重名返回 409。成功返回 201 裸记录（secret 输出掩码）。未配置外部服务时返回 501。",
        "operationId": "registerExternalService",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/RegisterExternalServiceRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "外部服务已登记（裸记录，secret 输出掩码）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ExternalService" }
              }
            }
          },
          "400": {
            "description": "清单解析或登记校验失败（附 CheckResult，不存储）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ExternalServiceRegisterError" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "同名外部服务已存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置外部服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/external-services/{name}": {
      "parameters": [
        {
          "name": "name",
          "in": "path",
          "required": true,
          "description": "外部服务名",
          "schema": { "type": "string" }
        }
      ],
      "get": {
        "tags": ["external-services"],
        "summary": "外部服务详情",
        "description": "返回裸记录对象；outputs 中 secretRef 输出以 ****** 掩码。未知名称返回 404。未配置外部服务时返回 501。",
        "operationId": "getExternalService",
        "responses": {
          "200": {
            "description": "外部服务详情（secret 输出掩码）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ExternalService" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置外部服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "delete": {
        "tags": ["external-services"],
        "summary": "删除外部服务",
        "description": "删除外部服务记录；已封存的密钥（dep:ext:<name>:*）保留。绑定它的部署在下次部署时因目标缺失而失败。未知名称返回 404。未配置外部服务时返回 501。",
        "operationId": "deleteExternalService",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "外部服务已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置外部服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/external-services/{name}/check": {
      "post": {
        "tags": ["external-services"],
        "summary": "复查外部服务连通性",
        "description": "按需重新校验已登记外部服务（先解密 secretRef 输出）：TCP 探测，postgres 且凭据齐全时另查库存在与 CONNECT/CREATE 权限；不修改存储记录。探测失败仍以 200 返回 CheckResult（reachable=false、error 携带原因）。未知名称返回 404。未配置外部服务时返回 501。",
        "operationId": "checkExternalService",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "外部服务名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "校验结果（失败时 reachable=false 且 error 非空）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ExternalServiceCheckResult" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置外部服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/external-services/{name}/sql-script": {
      "get": {
        "tags": ["external-services"],
        "summary": "生成建库脚本",
        "description": "按消费方生成建库清单（每个消费方一个独立库与账号 <consumer>/<consumer>_app 及所需授权），由客户 DBA 使用管理员账号执行——平台不接触外部数据库管理员账号（D-26）。consumers 为必填逗号分隔列表；脚本中的 :password 占位符须在执行前替换为交付口令。仅支持 postgres/mysql。缺少/非法 consumers 或不支持的 provides 返回 400，未知名称返回 404。GET 请求豁免 CSRF。未配置外部服务时返回 501。",
        "operationId": "externalServiceSQLScript",
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "外部服务名",
            "schema": { "type": "string" }
          },
          {
            "name": "consumers",
            "in": "query",
            "required": true,
            "description": "消费方名列表（逗号分隔；字母/数字开头，可含下划线与短横线）",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "建库脚本",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ExternalServiceSQLScript" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置外部服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/site-secrets": {
      "get": {
        "tags": ["site-secrets"],
        "summary": "站点密钥元数据列表",
        "description": "返回全部站点级（site:<siteKey>）与实例级（dep:<deploymentID>:<param>）密钥的元数据：名称/生成方式/immutable/rotate:dual/是否有 previous/创建与轮换时间。永不返回值。未配置站点密钥服务时返回 501。",
        "operationId": "listSiteSecrets",
        "responses": {
          "200": {
            "description": "密钥元数据列表（无值）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/SiteSecretList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置站点密钥服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/site-secrets/{key}/rotate": {
      "post": {
        "tags": ["site-secrets"],
        "summary": "轮换站点密钥",
        "description": "为 rotate:dual 站点密钥生成新值，旧 current 降为 previous（保留至 clear-previous）。immutable、非 dual 或用户自供值（无生成器）的密钥拒绝轮换（400）；未知 key 返回 404。成功返回 204。未配置站点密钥服务时返回 501。",
        "operationId": "rotateSiteSecret",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "key",
            "in": "path",
            "required": true,
            "description": "站点密钥 siteKey（存储名 site:<key>）",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "密钥已轮换（previous 保留）" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置站点密钥服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/site-secrets/{key}/clear-previous": {
      "post": {
        "tags": ["site-secrets"],
        "summary": "清除站点密钥 previous 值",
        "description": "在所有消费方确认轮换完成后丢弃 previous 值；幂等。未知 key 返回 404。成功返回 204。未配置站点密钥服务时返回 501。",
        "operationId": "clearPreviousSiteSecret",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "key",
            "in": "path",
            "required": true,
            "description": "站点密钥 siteKey（存储名 site:<key>）",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "previous 值已清除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置站点密钥服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/artifacts": {
      "get": {
        "tags": ["artifacts"],
        "summary": "制品元数据列表",
        "description": "返回全部制品的元数据（最新优先）。制品字节的下载走 mTLS 端点 GET /api/v1/artifacts/{sha256}（agent 客户端证书认证，支持 Range），不在本管理 API 内。未配置制品服务时返回 501。",
        "operationId": "listArtifacts",
        "responses": {
          "200": {
            "description": "制品元数据列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ArtifactList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置制品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/trusted-keys": {
      "get": {
        "tags": ["trusted-keys"],
        "summary": "受信公钥列表",
        "description": "返回全部受信发布方公钥，按 name/key_id 排序。",
        "operationId": "listTrustedKeys",
        "responses": {
          "200": {
            "description": "受信公钥列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/TrustedKeyList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      },
      "post": {
        "tags": ["trusted-keys"],
        "summary": "添加受信公钥",
        "description": "登记 PEM（PKIX）编码的 ed25519 发布方公钥；key_id 由公钥推导（hex(sha256(pub)[:8])）。重复添加同一公钥返回 409。",
        "operationId": "addTrustedKey",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/AddTrustedKeyRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "公钥已登记",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/AddTrustedKeyResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "该公钥已在受信表中",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/trusted-keys/{key_id}": {
      "parameters": [
        {
          "name": "key_id",
          "in": "path",
          "required": true,
          "description": "公钥 ID（hex16）",
          "schema": { "type": "string" }
        }
      ],
      "delete": {
        "tags": ["trusted-keys"],
        "summary": "移除受信公钥",
        "description": "从受信表移除公钥；此后该密钥签名的包将无法导入。已导入包的 trust 记录不受影响。",
        "operationId": "removeTrustedKey",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "公钥已移除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/metrics/query": {
      "get": {
        "tags": ["metrics"],
        "summary": "即时 PromQL 查询",
        "description": "在指定时刻（默认当前时间）求值 PromQL 表达式，响应为 Prometheus HTTP API 格式。未配置指标存储时返回 501。",
        "operationId": "metricsQuery",
        "parameters": [
          {
            "name": "query",
            "in": "query",
            "required": true,
            "description": "PromQL 表达式",
            "schema": { "type": "string" }
          },
          {
            "name": "time",
            "in": "query",
            "required": false,
            "description": "求值时刻（RFC3339），默认当前时间",
            "schema": { "type": "string", "format": "date-time" }
          }
        ],
        "responses": {
          "200": {
            "description": "查询结果",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/MetricsResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": {
            "description": "未配置指标存储",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/metrics/query_range": {
      "get": {
        "tags": ["metrics"],
        "summary": "区间 PromQL 查询",
        "description": "在 [start, end] 区间按 step 步长求值 PromQL 表达式，最多 11000 个求值点。未配置指标存储时返回 501。",
        "operationId": "metricsQueryRange",
        "parameters": [
          {
            "name": "query",
            "in": "query",
            "required": true,
            "description": "PromQL 表达式",
            "schema": { "type": "string" }
          },
          {
            "name": "start",
            "in": "query",
            "required": true,
            "description": "区间起点（RFC3339）",
            "schema": { "type": "string", "format": "date-time" }
          },
          {
            "name": "end",
            "in": "query",
            "required": true,
            "description": "区间终点（RFC3339），必须晚于 start",
            "schema": { "type": "string", "format": "date-time" }
          },
          {
            "name": "step",
            "in": "query",
            "required": false,
            "description": "求值步长，Go duration 字符串（如 \"1m\"），默认 1m",
            "schema": { "type": "string", "default": "1m" }
          }
        ],
        "responses": {
          "200": {
            "description": "查询结果",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/MetricsResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": {
            "description": "未配置指标存储",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/audit/logs": {
      "get": {
        "tags": ["audit"],
        "summary": "审计日志",
        "description": "返回 start <= timestamp <= end 的审计记录（最新优先）。start 默认 end 前 24 小时，end 默认当前时间，limit 默认 100、上限 1000。",
        "operationId": "listAuditLogs",
        "parameters": [
          {
            "name": "start",
            "in": "query",
            "required": false,
            "description": "起始时间（RFC3339），默认 end 前 24 小时",
            "schema": { "type": "string", "format": "date-time" }
          },
          {
            "name": "end",
            "in": "query",
            "required": false,
            "description": "截止时间（RFC3339），默认当前时间",
            "schema": { "type": "string", "format": "date-time" }
          },
          {
            "name": "limit",
            "in": "query",
            "required": false,
            "description": "返回条数上限，默认 100，最大 1000",
            "schema": { "type": "integer", "default": 100, "maximum": 1000 }
          }
        ],
        "responses": {
          "200": {
            "description": "审计日志列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/AuditLogList" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/audit/verify": {
      "post": {
        "tags": ["audit"],
        "summary": "校验审计哈希链",
        "description": "重算审计日志哈希链，返回是否完整。损坏时 valid=false 并附错误信息。",
        "operationId": "verifyAuditChain",
        "responses": {
          "200": {
            "description": "校验结果",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "valid": { "type": "boolean" },
                    "error": { "type": "string" }
                  }
                }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/nodes/{id}/facts": {
      "get": {
        "tags": ["nodes"],
        "summary": "节点主机信息",
        "description": "返回节点最近上报的主机 facts（操作系统/内核/磁盘/网卡等）。尚未上报时 404。",
        "operationId": "getNodeFacts",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "主机 facts（JSON 对象）" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/nodes/{id}/facts-history": {
      "get": {
        "tags": ["nodes"],
        "summary": "节点主机信息变更历史",
        "description": "返回节点 facts 的历史快照（最新优先），用于变更历史展示。",
        "operationId": "getNodeFactsHistory",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "{ history: [{ changed_at, facts }] }" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/backup": {
      "post": {
        "tags": ["backup"],
        "summary": "创建备份",
        "description": "快照控制面数据（SQLite VACUUM INTO + TSDB 文件）为 tar.gz，存于 <DataDir>/backups。不含主密钥。恢复须停服务走 CLI（opsx restore）。",
        "operationId": "createBackup",
        "responses": {
          "201": { "description": "备份元数据 { name, size, created_at }" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "未配置数据目录" }
        }
      }
    },
    "/api/v1/backups": {
      "get": {
        "tags": ["backup"],
        "summary": "备份列表",
        "description": "列出 <DataDir>/backups 下的备份归档（最新优先）。",
        "operationId": "listBackups",
        "responses": {
          "200": { "description": "{ backups: [{ name, size, created_at }] }" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "未配置数据目录" }
        }
      }
    },
    "/api/v1/backups/{name}/download": {
      "get": {
        "tags": ["backup"],
        "summary": "下载备份",
        "description": "流式下载指定备份归档。name 校验为纯文件名，防路径穿越。",
        "operationId": "downloadBackup",
        "parameters": [
          { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "tar.gz 二进制流" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/key-escrow/status": {
      "get": {
        "tags": ["backup"],
        "summary": "主密钥托管状态",
        "description": "返回主密钥文件是否存在。导出/导入须走 CLI（opsx key-export / key-import，需交互口令）。",
        "operationId": "keyEscrowStatus",
        "responses": {
          "200": { "description": "{ master_key_present, master_key_file }" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "未配置主密钥路径" }
        }
      }
    },
    "/api/v1/settings": {
      "get": {
        "tags": ["settings"],
        "summary": "读取系统设置",
        "description": "返回各配置项当前值（存储值或默认值）与默认值。服务端选项（TSDB/心跳/证书）修改后需重启生效。",
        "operationId": "getSettings",
        "responses": {
          "200": { "description": "{ settings: {key:value}, defaults: {key:value} }" },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      },
      "put": {
        "tags": ["settings"],
        "summary": "更新系统设置",
        "description": "校验并持久化设置。仅接受已知键，值不可为空，未知键 400。",
        "operationId": "putSettings",
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "settings": { "type": "object", "additionalProperties": { "type": "string" } }
                }
              }
            }
          }
        },
        "responses": {
          "200": { "description": "更新后的 { settings, defaults }" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/init": {
      "post": {
        "tags": ["init"],
        "summary": "首次启动初始化",
        "description": "使用首次启动时控制台输出的一次性初始化令牌创建 admin 用户。初始化完成后该端点拒绝再次调用（403）。无需会话。",
        "operationId": "initSystem",
        "security": [],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/InitRequest" }
            }
          }
        },
        "responses": {
          "200": { "description": "初始化成功，admin 用户已创建" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "403": {
            "description": "初始化令牌无效或系统已完成初始化",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/openapi.json": {
      "get": {
        "tags": ["docs"],
        "summary": "OpenAPI 文档",
        "description": "返回本 OpenAPI 3.0 文档。公开端点，无需认证。",
        "operationId": "getOpenAPISpec",
        "security": [],
        "responses": {
          "200": {
            "description": "OpenAPI 3.0 文档",
            "content": {
              "application/json": {
                "schema": { "type": "object" }
              }
            }
          }
        }
      }
    }
  },
  "components": {
    "securitySchemes": {
      "sessionCookie": {
        "type": "apiKey",
        "in": "cookie",
        "name": "opsx_session",
        "description": "登录成功后由 Set-Cookie 下发的会话 ID。"
      },
      "csrfToken": {
        "type": "apiKey",
        "in": "header",
        "name": "X-CSRF-Token",
        "description": "双提交 CSRF 令牌，必须与 _csrf Cookie 的值一致；仅变更类请求需要。"
      }
    },
    "responses": {
      "BadRequest": {
        "description": "请求参数或请求体无效",
        "content": {
          "application/json": {
            "schema": { "$ref": "#/components/schemas/Error" }
          }
        }
      },
      "Unauthorized": {
        "description": "未认证或会话已过期",
        "content": {
          "application/json": {
            "schema": { "$ref": "#/components/schemas/Error" }
          }
        }
      },
      "Forbidden": {
        "description": "CSRF 校验失败或无权执行该操作",
        "content": {
          "application/json": {
            "schema": { "$ref": "#/components/schemas/Error" }
          }
        }
      },
      "NotFound": {
        "description": "资源不存在",
        "content": {
          "application/json": {
            "schema": { "$ref": "#/components/schemas/Error" }
          }
        }
      },
      "InternalError": {
        "description": "服务端内部错误",
        "content": {
          "application/json": {
            "schema": { "$ref": "#/components/schemas/Error" }
          }
        }
      }
    },
    "schemas": {
      "Error": {
        "type": "object",
        "required": ["error"],
        "properties": {
          "error": { "type": "string", "description": "错误信息" }
        }
      },
      "LoginRequest": {
        "type": "object",
        "required": ["username", "password"],
        "properties": {
          "username": { "type": "string" },
          "password": { "type": "string", "format": "password" }
        }
      },
      "LoginResponse": {
        "type": "object",
        "required": ["username", "csrf_token"],
        "properties": {
          "username": { "type": "string" },
          "csrf_token": {
            "type": "string",
            "description": "与 _csrf Cookie 一致；变更类请求需通过 X-CSRF-Token 头回传"
          }
        }
      },
      "User": {
        "type": "object",
        "required": ["username", "role"],
        "properties": {
          "username": { "type": "string" },
          "role": {
            "type": "string",
            "enum": ["admin"],
            "description": "M1 仅有 admin 角色"
          }
        }
      },
      "IdentityFeatures": {
        "type": "object",
        "description": "主机身份指纹",
        "properties": {
          "machine_id": { "type": "string" },
          "macs": { "type": "array", "items": { "type": "string" } },
          "hostname": { "type": "string" },
          "disk_serials": { "type": "array", "items": { "type": "string" } }
        }
      },
      "Node": {
        "type": "object",
        "properties": {
          "id": { "type": "string" },
          "hostname": { "type": "string" },
          "role": { "type": "string" },
          "group": { "type": "string" },
          "identity": { "$ref": "#/components/schemas/IdentityFeatures" },
          "status": { "type": "string" },
          "agent_version": { "type": "string" },
          "outdated": { "type": "boolean" },
          "last_addr": { "type": "string" },
          "last_seen": {
            "type": "string",
            "format": "date-time",
            "nullable": true,
            "description": "最近一次连接时间；从未连接时为 null"
          },
          "clock_skew_ms": { "type": "integer", "format": "int64" },
          "suspected_copy": { "type": "boolean" },
          "cert_serial": { "type": "string" },
          "cert_not_after": { "type": "string", "format": "date-time" },
          "created_at": { "type": "string", "format": "date-time" }
        }
      },
      "NodeList": {
        "type": "object",
        "required": ["nodes"],
        "properties": {
          "nodes": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/Node" }
          }
        }
      },
      "LogLine": {
        "type": "object",
        "description": "一条日志（SSE data 事件载荷）",
        "properties": {
          "timestamp": {
            "type": "integer",
            "format": "int64",
            "description": "Unix 毫秒；journald 取日志时间，容器日志取接收时间"
          },
          "stream": {
            "type": "string",
            "enum": ["stdout", "stderr"],
            "description": "日志流；journald PRIORITY≤3 归为 stderr"
          },
          "message": { "type": "string", "description": "日志内容（单行，超过 64KiB 截断）" }
        }
      },
      "CreateTokenRequest": {
        "type": "object",
        "required": ["group"],
        "properties": {
          "group": { "type": "string", "description": "令牌绑定的分组" },
          "ttl": {
            "type": "string",
            "description": "有效期，Go duration 字符串（如 \"1h\"）；缺省使用默认 TTL"
          }
        }
      },
      "CreateTokenResponse": {
        "type": "object",
        "required": ["token", "ca_fingerprint"],
        "properties": {
          "token": {
            "type": "string",
            "description": "一次性接入令牌，完整值仅在此响应中出现"
          },
          "ca_fingerprint": {
            "type": "string",
            "description": "控制面 CA 证书指纹，agent 用于固定控制面"
          }
        }
      },
      "Token": {
        "type": "object",
        "properties": {
          "id": { "type": "string", "description": "令牌 ID（不含密钥部分）" },
          "group": { "type": "string" },
          "expires_at": { "type": "string", "format": "date-time" },
          "used_at": {
            "type": "string",
            "format": "date-time",
            "nullable": true,
            "description": "使用时间；未使用时为 null"
          }
        }
      },
      "TokenList": {
        "type": "object",
        "required": ["tokens"],
        "properties": {
          "tokens": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/Token" }
          }
        }
      },
      "CreateTaskRequest": {
        "type": "object",
        "required": ["node_id", "steps"],
        "properties": {
          "node_id": { "type": "string", "description": "目标节点 ID" },
          "instance": {
            "type": "string",
            "description": "实例名，可选；为空时按节点级加锁"
          },
          "steps": {
            "type": "array",
            "minItems": 1,
            "items": { "$ref": "#/components/schemas/TaskStep" }
          }
        }
      },
      "TaskStep": {
        "type": "object",
        "required": ["id", "idempotency_key", "module"],
        "properties": {
          "id": { "type": "string", "description": "步骤 ID，任务内唯一" },
          "idempotency_key": {
            "type": "string",
            "description": "幂等键；agent 重复收到同一幂等键的步骤时直接返回上次结果"
          },
          "module": {
            "type": "string",
            "description": "内置模块名，如 file.write、exec.command"
          },
          "args": {
            "type": "object",
            "description": "模块参数，JSON 对象；缺省为空对象"
          },
          "timeout_seconds": {
            "type": "integer",
            "format": "int64",
            "minimum": 0,
            "description": "步骤超时（秒）；0 使用模块默认超时"
          }
        }
      },
      "Task": {
        "type": "object",
        "properties": {
          "id": { "type": "string" },
          "node_id": { "type": "string" },
          "instance": { "type": "string" },
          "status": {
            "type": "string",
            "enum": ["pending", "running", "succeeded", "failed", "cancelled", "unknown"]
          },
          "steps": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/TaskStep" }
          },
          "created_at": { "type": "string", "format": "date-time" },
          "updated_at": { "type": "string", "format": "date-time" }
        }
      },
      "TaskEvent": {
        "type": "object",
        "properties": {
          "task_id": { "type": "string" },
          "step_id": { "type": "string", "description": "任务级事件为空" },
          "seq": {
            "type": "integer",
            "format": "int64",
            "description": "任务内从 1 单调递增"
          },
          "type": {
            "type": "string",
            "enum": ["task_started", "step_started", "log", "step_succeeded", "step_failed", "task_succeeded", "task_failed", "task_cancelled"]
          },
          "timestamp": { "type": "string", "format": "date-time" },
          "message": { "type": "string" },
          "exit_code": { "type": "integer", "format": "int32" },
          "result": {
            "type": "object",
            "description": "步骤结果 JSON；无结果的事件省略该字段"
          }
        }
      },
      "TaskResponse": {
        "type": "object",
        "required": ["task"],
        "properties": {
          "task": { "$ref": "#/components/schemas/Task" }
        }
      },
      "TaskDetail": {
        "type": "object",
        "required": ["task", "events"],
        "properties": {
          "task": { "$ref": "#/components/schemas/Task" },
          "events": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/TaskEvent" }
          }
        }
      },
      "TaskList": {
        "type": "object",
        "required": ["tasks"],
        "properties": {
          "tasks": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/Task" }
          }
        }
      },
      "BaselineApplyRequest": {
        "type": "object",
        "required": ["node_id"],
        "properties": {
          "node_id": { "type": "string", "description": "目标节点 ID" },
          "params": {
            "type": "object",
            "description": "覆盖内置基线包参数默认值；未声明的键会被拒绝（400）。缺省键使用包默认值",
            "properties": {
              "ntp_servers": {
                "type": "array",
                "items": { "type": "string" },
                "default": [],
                "description": "NTP 服务器列表；非空时 time.sync 以 client 模式配置 chrony"
              },
              "hostname": { "type": "string", "default": "", "description": "主机名；非空时执行 hostname.set" },
              "ops_user": { "type": "string", "default": "ops", "description": "运维用户名（user.create，系统用户）" },
              "swap_off": { "type": "boolean", "default": true, "description": "是否关闭 swap（swap.off）" },
              "serve": { "type": "boolean", "default": false, "description": "本机作为站点 NTP 服务端（D-30，time.sync serve 模式）；需人工确认控制面所在机器" },
              "allow_subnet": { "type": "string", "default": "10.0.0.0/8", "description": "serve 模式允许访问的站点内网段（CIDR）" },
              "ports": {
                "type": "array",
                "default": [],
                "description": "防火墙开放端口清单；非空时执行 firewall.open",
                "items": {
                  "type": "object",
                  "required": ["port", "proto"],
                  "properties": {
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "proto": { "type": "string", "enum": ["tcp", "udp"] }
                  }
                }
              },
              "dry_run": { "type": "boolean", "default": false, "description": "true 时只执行 selinux.check 与 disk.identify 两个只读步骤" },
              "sysctl": {
                "type": "object",
                "default": { "vm.overcommit_memory": "1" },
                "description": "sysctl 键值表；每个键生成一个 sysctl.set 步骤，值可为字符串/数字/布尔",
                "additionalProperties": { "type": ["string", "number", "boolean"] }
              },
              "nofile": { "type": "integer", "default": 65536, "minimum": 1, "description": "* soft/hard nofile 限制值" }
            }
          }
        }
      },
      "BaselineApplyResponse": {
        "type": "object",
        "required": ["task_id", "status"],
        "properties": {
          "task_id": { "type": "string", "description": "基线任务 ID（instance 固定为 baseline）" },
          "status": {
            "type": "string",
            "enum": ["pending", "running", "succeeded", "failed", "cancelled", "unknown"],
            "description": "创建时的任务状态；预检失败时为 failed"
          },
          "error": { "type": "string", "description": "预检失败原因；仅预检失败时出现，详情见任务事件" }
        }
      },
      "BaselineParamsResponse": {
        "type": "object",
        "required": ["package", "params", "defaults", "last_task"],
        "properties": {
          "package": {
            "type": "object",
            "properties": {
              "id": { "type": "string", "description": "内置基线包 ID（server-baseline-1.0.0-1）" },
              "name": { "type": "string" },
              "version": { "type": "string" },
              "revision": { "type": "integer" },
              "trust": { "type": "string", "enum": ["builtin"], "description": "内置包信任级别" }
            }
          },
          "params": { "type": "object", "description": "包 params schema（JSON Schema 子集，含 properties.*.default）" },
          "defaults": { "type": "object", "description": "参数默认值表（properties.*.default）" },
          "last_task": {
            "type": "object",
            "nullable": true,
            "description": "该节点最近一个 instance=baseline 任务；无基线任务时为 null",
            "properties": {
              "id": { "type": "string" },
              "status": { "type": "string" },
              "created_at": { "type": "string", "format": "date-time" },
              "updated_at": { "type": "string", "format": "date-time" }
            }
          }
        }
      },
      "PackageSummary": {
        "type": "object",
        "properties": {
          "id": { "type": "string", "description": "包 ID：name-version-revision" },
          "name": { "type": "string" },
          "version": { "type": "string" },
          "revision": { "type": "integer" },
          "trust": {
            "type": "string",
            "enum": ["signed", "unsigned"],
            "description": "信任级别：signed 为受信密钥验签通过，unsigned 为配置允许后导入的未签名包"
          },
          "signer_key_id": { "type": "string", "description": "签名公钥 ID；未签名包为空" },
          "created_at": { "type": "string", "format": "date-time" }
        }
      },
      "PackageList": {
        "type": "object",
        "required": ["packages"],
        "properties": {
          "packages": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/PackageSummary" }
          }
        }
      },
      "PackageResponse": {
        "type": "object",
        "required": ["package"],
        "properties": {
          "package": { "$ref": "#/components/schemas/PackageSummary" }
        }
      },
      "PackageDetail": {
        "type": "object",
        "required": ["package", "manifest", "lock"],
        "properties": {
          "package": { "$ref": "#/components/schemas/PackageSummary" },
          "manifest": { "type": "string", "description": "package.yaml 原文（YAML 文本）" },
          "lock": { "type": "string", "description": "artifacts.lock 原文（YAML 文本）" }
        }
      },
      "DeployRequest": {
        "type": "object",
        "required": ["package_id"],
        "properties": {
          "package_id": { "type": "string", "description": "包 ID（name-version-revision）" },
          "node_ids": {
            "type": "array",
            "items": { "type": "string" },
            "description": "目标节点 ID 列表；与 group 二选一。不存在的节点记录为该节点的错误，不影响其余节点"
          },
          "group": { "type": "string", "description": "目标分组（展开为该组全部节点）；与 node_ids 二选一" },
          "params": { "type": "object", "description": "覆盖包参数默认值；缺省键使用包默认值" },
          "instance": {
            "type": "string",
            "description": "任务实例名；缺省为包名。scope:instance 包必填"
          }
        }
      },
      "DeployNodeResult": {
        "type": "object",
        "required": ["node_id"],
        "properties": {
          "node_id": { "type": "string" },
          "task_id": { "type": "string", "description": "创建的任务 ID；未创建任务时省略（预检失败仍创建 failed 任务）" },
          "status": {
            "type": "string",
            "enum": ["pending", "running", "succeeded", "failed", "cancelled", "unknown"],
            "description": "创建时的任务状态；未创建任务时省略"
          },
          "error": { "type": "string", "description": "该节点的失败原因；成功时省略" },
          "note": { "type": "string", "description": "补充说明；节点平台缺失默认 linux/amd64 时记录" }
        }
      },
      "DeployResponse": {
        "type": "object",
        "required": ["tasks"],
        "properties": {
          "tasks": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployNodeResult" }
          }
        }
      },
      "DeployPreviewRequest": {
        "type": "object",
        "required": ["package_id", "node_id"],
        "properties": {
          "package_id": { "type": "string", "description": "包 ID（name-version-revision）" },
          "node_id": { "type": "string", "description": "预览目标节点 ID" },
          "params": { "type": "object", "description": "覆盖包参数默认值；缺省键使用包默认值" },
          "instance": { "type": "string", "description": "实例名；缺省为包名。scope:instance 包必填" }
        }
      },
      "DeployStep": {
        "type": "object",
        "required": ["id", "module", "args"],
        "properties": {
          "id": { "type": "string", "description": "步骤 ID" },
          "module": { "type": "string", "description": "模块名，如 artifact.fetch、file.write、systemd.install" },
          "args": { "type": "object", "description": "渲染后的模块参数 JSON 对象" }
        }
      },
      "DeployFile": {
        "type": "object",
        "required": ["path", "content", "mode"],
        "properties": {
          "path": { "type": "string", "description": "节点上的目标路径（release/shared 目录内）" },
          "content": { "type": "string", "description": "渲染后的文件内容（不含模板语法）" },
          "mode": { "type": "string", "description": "八进制权限字符串，如 0644；env 文件为 0600" }
        }
      },
      "DeployPreflightItem": {
        "type": "object",
        "required": ["type", "args"],
        "properties": {
          "type": { "type": "string", "description": "预检类型：kernel/cgroup/conflicts/disk_free/clock/port_free/http" },
          "args": { "type": "object", "description": "按目标节点渲染后的预检参数 JSON 对象" }
        }
      },
      "DeployPreviewResponse": {
        "type": "object",
        "required": ["steps", "files", "preflight"],
        "properties": {
          "steps": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployStep" }
          },
          "files": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployFile" }
          },
          "preflight": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployPreflightItem" }
          },
          "note": { "type": "string", "description": "补充说明；节点平台缺失默认 linux/amd64 时记录" }
        }
      },
      "DeploymentTargets": {
        "type": "object",
        "description": "目标选择器：group 选中该分组全部节点，nodes 显式指定节点 ID 列表；至少提供其一（同时提供时 group 优先）",
        "properties": {
          "group": { "type": "string", "description": "节点分组名" },
          "nodes": {
            "type": "array",
            "items": { "type": "string" },
            "description": "显式目标节点 ID 列表"
          }
        }
      },
      "DeploymentRollout": {
        "type": "object",
        "description": "分批滚动策略；缺省 batch=1、max_failures=0",
        "properties": {
          "batch": { "type": "integer", "description": "每批节点数（非正数按 1 处理）", "default": 1 },
          "max_failures": { "type": "integer", "description": "批内允许的最大失败数，超过即停止后续批次", "default": 0 }
        }
      },
      "CreateDeploymentRequest": {
        "type": "object",
        "required": ["name", "package_id", "runtime", "targets"],
        "properties": {
          "name": { "type": "string", "description": "实例名（唯一，同时作为任务 instance 与节点上的应用目录名）" },
          "package_id": { "type": "string", "description": "包 ID（name-version-revision）" },
          "runtime": { "type": "string", "enum": ["systemd", "compose"], "description": "运行时" },
          "targets": { "$ref": "#/components/schemas/DeploymentTargets" },
          "values": { "type": "object", "description": "覆盖包参数默认值的模板参数 JSON 对象；secret 参数只写，响应中以 ****** 掩码" },
          "bind": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "依赖绑定：包 requires 的依赖名 → 目标名（已登记外部服务或已有部署实例）；每个目标必须存在，否则 400"
          },
          "rollout": { "$ref": "#/components/schemas/DeploymentRollout" },
          "replicas": { "type": "integer", "description": "副本数（P1 仅记录，不参与滚动）", "default": 0 }
        }
      },
      "UpgradeDeploymentRequest": {
        "type": "object",
        "required": ["package_id"],
        "properties": {
          "package_id": { "type": "string", "description": "升级目标包 ID（name-version-revision）" }
        }
      },
      "DeploymentNode": {
        "type": "object",
        "description": "实例内一个节点的滚动状态",
        "properties": {
          "node_id": { "type": "string" },
          "current_version": { "type": "string", "description": "节点当前运行的包版本；未部署时为空" },
          "previous_version": { "type": "string", "description": "上一版本（回滚目标）；无则为空" },
          "status": {
            "type": "string",
            "enum": ["pending", "deploying", "running", "failed", "rolled_back"]
          },
          "release_dir": { "type": "string", "description": "当前 release 目录" },
          "updated_at": { "type": "string", "format": "date-time" }
        }
      },
      "Deployment": {
        "type": "object",
        "description": "部署实例（create/get 裸对象返回，list 包装在 deployments 数组内）",
        "properties": {
          "id": { "type": "string" },
          "name": { "type": "string" },
          "package_id": { "type": "string", "description": "当前绑定的包；升级成功后改绑新包" },
          "runtime": { "type": "string", "enum": ["systemd", "compose"] },
          "targets": { "$ref": "#/components/schemas/DeploymentTargets" },
          "values": { "type": "object", "description": "模板参数 JSON 对象；缺省为空对象；secret 参数以 ****** 掩码（只写）" },
          "bind": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "依赖绑定 JSON 对象（依赖名 → 外部服务/部署名）；缺省为 {}"
          },
          "rollout": { "$ref": "#/components/schemas/DeploymentRollout" },
          "replicas": { "type": "integer" },
          "created_at": { "type": "string", "format": "date-time" },
          "updated_at": { "type": "string", "format": "date-time" },
          "nodes": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeploymentNode" },
            "description": "每节点滚动状态（按 node_id 排序）；未部署时为空数组"
          }
        }
      },
      "DeploymentList": {
        "type": "object",
        "required": ["deployments"],
        "properties": {
          "deployments": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/Deployment" }
          }
        }
      },
      "DeploymentAccepted": {
        "type": "object",
        "required": ["status"],
        "properties": {
          "status": {
            "type": "string",
            "enum": ["deploying", "upgrading", "rolling_back"],
            "description": "异步操作已受理；客户端轮询实例详情的 nodes 状态直至终态"
          }
        }
      },
      "DeploymentPreviewResponse": {
        "type": "object",
        "required": ["steps", "files", "changes", "preflight"],
        "properties": {
          "steps": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployStep" },
            "description": "渲染后的步骤序列；同版本预览跳过制品下发步骤"
          },
          "files": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployFile" }
          },
          "changes": {
            "type": "array",
            "items": { "type": "string" },
            "description": "相对首个目标节点当前版本的变化描述（首次部署/升级/仅配置变更、新镜像、新文件/变更文件）"
          },
          "preflight": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/DeployPreflightItem" },
            "description": "包声明的预检项（规范化参数，模板字符串保留原样）"
          }
        }
      },
      "SaveConfigGroupRequest": {
        "type": "object",
        "required": ["name"],
        "description": "创建/更新配置组请求；更新（PUT /{name}）时 name 可省略，若存在必须与路径一致",
        "properties": {
          "name": { "type": "string", "description": "配置组名（仅限字母/数字/下划线）" },
          "schema": {
            "description": "JSON Schema 子集：YAML 字符串或 JSON 对象；缺省为空 schema（values 必须为空）",
            "oneOf": [
              { "type": "string" },
              { "type": "object" }
            ]
          },
          "values": { "type": "object", "description": "用户值 JSON 对象，须通过 schema 校验（未声明的键被拒绝）" }
        }
      },
      "ConfigGroup": {
        "type": "object",
        "description": "共享配置组（create/get/update 裸对象返回，list 包装在 config_groups 数组内）",
        "properties": {
          "name": { "type": "string" },
          "schema": { "type": "object", "description": "JSON Schema 子集（存储为 YAML，响应渲染为解析后的 JSON 对象）；空 schema 为 {}" },
          "values": { "type": "object", "description": "用户值 JSON 对象；缺省为 {}" },
          "created_at": { "type": "string", "format": "date-time" },
          "updated_at": { "type": "string", "format": "date-time" }
        }
      },
      "ConfigGroupList": {
        "type": "object",
        "required": ["config_groups"],
        "properties": {
          "config_groups": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/ConfigGroup" }
          }
        }
      },
      "ConfigGroupApplyAccepted": {
        "type": "object",
        "required": ["status", "affected"],
        "properties": {
          "status": { "type": "string", "enum": ["applying"], "description": "应用已受理；受影响实例异步重部署" },
          "affected": {
            "type": "array",
            "items": { "type": "string" },
            "description": "受影响部署名列表（包 uses 引用该配置组）；无引用时为空数组"
          }
        }
      },
      "RegisterExternalServiceRequest": {
        "type": "object",
        "required": ["manifest"],
        "properties": {
          "manifest": { "type": "string", "description": "ExternalService 清单 YAML 原文（kind: ExternalService）" },
          "secrets": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "secretRef 输出名 → 明文值（只写：校验后封存，永不回显或写入审计）"
          }
        }
      },
      "ExternalService": {
        "type": "object",
        "description": "已登记外部服务（register/get 裸对象返回，list 包装在 external_services 数组内）",
        "properties": {
          "name": { "type": "string" },
          "provides": { "type": "string", "description": "提供的服务类型（如 postgres/mysql）" },
          "version": { "type": "string" },
          "outputs": {
            "type": "object",
            "description": "输出映射：字面量原样返回，secretRef 输出以 ****** 掩码"
          },
          "health": { "type": "object", "description": "探测配置（tcp/http），解析后的 JSON 对象" },
          "created_at": { "type": "string", "format": "date-time" },
          "updated_at": { "type": "string", "format": "date-time" }
        }
      },
      "ExternalServiceList": {
        "type": "object",
        "required": ["external_services"],
        "properties": {
          "external_services": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/ExternalService" }
          }
        }
      },
      "ExternalServiceCheckResult": {
        "type": "object",
        "description": "连通性校验结果：reachable 为 TCP 探测结果；database_exists/missing_privileges 仅对声明完整凭据的 postgres 评估",
        "required": ["reachable", "database_exists", "missing_privileges", "error"],
        "properties": {
          "reachable": { "type": "boolean" },
          "database_exists": { "type": "boolean" },
          "missing_privileges": {
            "type": "array",
            "items": { "type": "string" },
            "description": "缺失的库级权限（CONNECT/CREATE）；无缺失时为空数组"
          },
          "error": { "type": "string", "description": "失败原因；成功时为空" }
        }
      },
      "ExternalServiceRegisterError": {
        "type": "object",
        "required": ["error", "check"],
        "description": "登记失败响应（400）：清单解析失败时 check 为零值",
        "properties": {
          "error": { "type": "string" },
          "check": { "$ref": "#/components/schemas/ExternalServiceCheckResult" }
        }
      },
      "ExternalServiceSQLScript": {
        "type": "object",
        "required": ["script"],
        "properties": {
          "script": { "type": "string", "description": "建库脚本（:password 占位符须由 DBA 替换后执行）" }
        }
      },
      "SiteSecretMeta": {
        "type": "object",
        "description": "密钥元数据（永不包含值）",
        "properties": {
          "name": { "type": "string", "description": "存储名：site:<siteKey> 或 dep:<deploymentID>:<param>" },
          "generate": { "type": "string", "description": "生成方式（random32/hex64/tls-cert/pkcs12 等）；用户自供值为空" },
          "immutable": { "type": "boolean" },
          "dual": { "type": "boolean", "description": "rotate:dual（轮换保留 previous）" },
          "has_previous": { "type": "boolean" },
          "created_at": { "type": "string", "format": "date-time" },
          "rotated_at": { "type": "string", "format": "date-time", "nullable": true, "description": "最近轮换时间；从未轮换为 null" }
        }
      },
      "SiteSecretList": {
        "type": "object",
        "required": ["secrets"],
        "properties": {
          "secrets": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/SiteSecretMeta" }
          }
        }
      },
      "ArtifactMeta": {
        "type": "object",
        "properties": {
          "sha256": { "type": "string", "description": "内容 SHA-256（64 位小写 hex），即制品 ID" },
          "size": { "type": "integer", "format": "int64" },
          "name": { "type": "string", "description": "首次上传时的名称" },
          "created_at": { "type": "string", "format": "date-time" }
        }
      },
      "ArtifactList": {
        "type": "object",
        "required": ["artifacts"],
        "properties": {
          "artifacts": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/ArtifactMeta" }
          }
        }
      },
      "TrustedKey": {
        "type": "object",
        "properties": {
          "key_id": { "type": "string", "description": "hex(sha256(公钥)[:8])" },
          "name": { "type": "string" },
          "pubkey": { "type": "string", "description": "ed25519 原始公钥字节的 base64（标准编码）" },
          "created_at": { "type": "string", "format": "date-time" }
        }
      },
      "TrustedKeyList": {
        "type": "object",
        "required": ["keys"],
        "properties": {
          "keys": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/TrustedKey" }
          }
        }
      },
      "AddTrustedKeyRequest": {
        "type": "object",
        "required": ["name", "pubkey_pem"],
        "properties": {
          "name": { "type": "string", "description": "发布方名称" },
          "pubkey_pem": { "type": "string", "description": "PEM（PKIX \"PUBLIC KEY\"）编码的 ed25519 公钥" }
        }
      },
      "AddTrustedKeyResponse": {
        "type": "object",
        "required": ["key"],
        "properties": {
          "key": {
            "type": "object",
            "required": ["key_id", "name"],
            "properties": {
              "key_id": { "type": "string" },
              "name": { "type": "string" }
            }
          }
        }
      },
      "AuditLog": {
        "type": "object",
        "properties": {
          "id": { "type": "integer", "format": "int64" },
          "timestamp": { "type": "string", "format": "date-time" },
          "actor": { "type": "string" },
          "source_ip": { "type": "string" },
          "action": { "type": "string" },
          "target_type": { "type": "string" },
          "target_id": { "type": "string" },
          "params": { "type": "string", "description": "脱敏后的请求参数 JSON" },
          "result": {
            "type": "string",
            "enum": ["success", "denied", "failure"]
          }
        }
      },
      "AuditLogList": {
        "type": "object",
        "required": ["logs"],
        "properties": {
          "logs": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/AuditLog" }
          }
        }
      },
      "InitRequest": {
        "type": "object",
        "required": ["token", "password"],
        "properties": {
          "token": {
            "type": "string",
            "description": "首次启动时控制台输出的一次性初始化令牌"
          },
          "password": {
            "type": "string",
            "format": "password",
            "description": "admin 用户密码"
          }
        }
      },
      "MetricsResponse": {
        "type": "object",
        "description": "Prometheus HTTP API 响应格式",
        "required": ["status", "data"],
        "properties": {
          "status": { "type": "string", "enum": ["success"] },
          "data": {
            "type": "object",
            "required": ["resultType", "result"],
            "properties": {
              "resultType": {
                "type": "string",
                "enum": ["vector", "matrix", "scalar", "string"]
              },
              "result": {
                "description": "PromQL 求值结果，结构随 resultType 变化"
              }
            }
          }
        }
      }
    }
  }
}
`
