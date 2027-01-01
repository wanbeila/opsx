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
    { "name": "bundles", "description": "产品版本（Bundle）登记列表" },
    { "name": "products", "description": "已安装产品（安装/升级/恢复/计划/备份确认/组件回滚/删除）" },
    { "name": "gateway-routes", "description": "自定义网关路由（登记/列表/删除/冲突检查）" },
    { "name": "config-groups", "description": "共享配置组（CRUD + 应用重部署）" },
    { "name": "external-services", "description": "外部服务（登记校验/健康复查/建库脚本）" },
    { "name": "site-secrets", "description": "站点密钥元数据与轮换（永不返回值）" },
    { "name": "artifacts", "description": "制品元数据（下载走 mTLS 端点）" },
    { "name": "trusted-keys", "description": "包签名受信公钥" },
    { "name": "signing-keys", "description": "托管签名密钥（私钥经主密钥密封保存，接口不返回私钥）" },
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
    "/api/v1/nodes/ssh": {
      "post": {
        "tags": ["nodes"],
        "summary": "登记 SSH 无 Agent 节点",
        "description": "创建使用 SSH 直连管理的节点（access_mode=ssh）。credential_mode=stored 时使用主密钥加密保存凭据，credential_mode=ephemeral 时绝不落盘凭据。受 allowed_access_modes 策略约束（禁用 ssh 时返回 403）。响应与审计日志均不包含任何密码、私钥或口令。",
        "operationId": "createSSHNode",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["host", "user"],
                "properties": {
                  "id": { "type": "string" },
                  "hostname": { "type": "string" },
                  "group": { "type": "string" },
                  "host": { "type": "string" },
                  "port": { "type": "integer", "default": 22 },
                  "user": { "type": "string" },
                  "auth_type": { "type": "string", "enum": ["key", "password"], "default": "key" },
                  "credential_mode": { "type": "string", "enum": ["stored", "ephemeral"], "default": "ephemeral" },
                  "password": { "type": "string", "writeOnly": true },
                  "private_key_pem": { "type": "string", "writeOnly": true },
                  "passphrase": { "type": "string", "writeOnly": true },
                  "host_key_fp": { "type": "string" },
                  "deploy_root": { "type": "string", "default": "/opt/apps" }
                }
              }
            }
          }
        },
        "responses": {
          "201": {
            "description": "SSH 节点已创建",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "node": { "$ref": "#/components/schemas/Node" }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "节点 ID 已存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "主密钥未配置，无法加密保存凭据",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/nodes/{id}/ssh": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "节点 ID",
          "schema": { "type": "string" }
        }
      ],
      "put": {
        "tags": ["nodes"],
        "summary": "更新节点 SSH 配置",
        "description": "更新节点的 SSH 连接参数与凭据模式。切换为 ephemeral 时自动清除已加密保存的凭据。响应与审计日志均不包含任何密钥材料。",
        "operationId": "updateNodeSSH",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "host": { "type": "string" },
                  "port": { "type": "integer" },
                  "user": { "type": "string" },
                  "auth_type": { "type": "string", "enum": ["key", "password"] },
                  "credential_mode": { "type": "string", "enum": ["stored", "ephemeral"] },
                  "password": { "type": "string", "writeOnly": true },
                  "private_key_pem": { "type": "string", "writeOnly": true },
                  "passphrase": { "type": "string", "writeOnly": true },
                  "clear_credential": { "type": "boolean" },
                  "host_key_fp": { "type": "string" },
                  "deploy_root": { "type": "string" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "SSH 配置已更新",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "node": { "$ref": "#/components/schemas/Node" }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "主密钥未配置",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/nodes/{id}/test-ssh": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "节点 ID",
          "schema": { "type": "string" }
        }
      ],
      "post": {
        "tags": ["nodes"],
        "summary": "测试节点 SSH 连通性",
        "description": "使用已存储或一次性传入的 SSH 凭据测试连通性并探测 Linux 架构与 Docker 版本；成功时更新节点状态为 online 并写入主机 Facts，失败时置为 offline。",
        "operationId": "testNodeSSH",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": false,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "auth_type": { "type": "string", "enum": ["key", "password"] },
                  "password": { "type": "string", "writeOnly": true },
                  "private_key_pem": { "type": "string", "writeOnly": true },
                  "passphrase": { "type": "string", "writeOnly": true },
                  "host_key_fp": { "type": "string" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "SSH 探测结果",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "ok": { "type": "boolean" },
                    "status": { "type": "string" },
                    "os": { "type": "string" },
                    "arch": { "type": "string" },
                    "docker_version": { "type": "string" },
                    "host_key_fingerprint": { "type": "string" },
                    "message": { "type": "string" }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/nodes/{id}/install-agent": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "节点 ID",
          "schema": { "type": "string" }
        }
      ],
      "post": {
        "tags": ["nodes"],
        "summary": "为 SSH 节点远程安装 Agent",
        "description": "复用已存或一次性 SSH 凭据远程安装并接入 opsx-agent，保留原 SSH 配置与节点 ID 并将 access_mode 升级为 agent。受 allowed_access_modes 策略约束（禁用 agent 时返回 403）。",
        "operationId": "installNodeAgent",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": false,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "server_url": { "type": "string" },
                  "use_reverse_tunnel": { "type": "boolean" },
                  "remote_bind_port": { "type": "integer" },
                  "enable_port_forward": { "type": "boolean" },
                  "enable_manage": { "type": "boolean" },
                  "artifact_sha256": { "type": "string" },
                  "auth_type": { "type": "string", "enum": ["key", "password"] },
                  "password": { "type": "string", "writeOnly": true },
                  "private_key_pem": { "type": "string", "writeOnly": true },
                  "passphrase": { "type": "string", "writeOnly": true },
                  "host_key_fp": { "type": "string" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "Agent 安装完成并已切换 access_mode=agent",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "node": { "$ref": "#/components/schemas/Node" },
                    "result": { "type": "object" },
                    "tunnel": { "type": "object", "nullable": true }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "接入服务或主密钥未配置",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/nodes/{id}/uninstall-agent": {
      "parameters": [
        {
          "name": "id",
          "in": "path",
          "required": true,
          "description": "节点 ID",
          "schema": { "type": "string" }
        }
      ],
      "post": {
        "tags": ["nodes"],
        "summary": "远程卸载节点 Agent",
        "description": "下发 agent.uninstall 任务步骤并吊销节点证书记录。若节点存在 SSH 配置且 delete_node=false，则保留同一节点 ID 并将 access_mode 降级为 ssh；若 delete_node=true 则删除节点；否则将纯 Agent 节点标记为 stopped。",
        "operationId": "uninstallNodeAgent",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": false,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "purge": { "type": "boolean", "default": false },
                  "delete_node": { "type": "boolean", "default": false }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "卸载任务已下发且节点状态已转换",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "task_id": { "type": "string" },
                    "deleted": { "type": "boolean" },
                    "node": { "$ref": "#/components/schemas/Node" }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "节点已有进行中的卸载任务",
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
    "/api/v1/nodes/{id}/ssh-compose/status": {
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
        "tags": ["deployments"],
        "summary": "SSH 无 Agent 节点查询 Compose 容器状态",
        "description": "通过 SSH 在目标节点的 deploy_root/<instance> 目录执行 docker compose ps -a --format json。使用节点已存储的 SSH 凭据；若节点为 ephemeral 模式且未提供一次性凭据则返回 400。",
        "operationId": "getNodeSSHComposeStatus",
        "parameters": [
          {
            "name": "instance",
            "in": "query",
            "required": true,
            "description": "实例名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "容器实时状态列表",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "instance": { "type": "string" },
                    "instance_dir": { "type": "string" },
                    "containers": {
                      "type": "array",
                      "items": {
                        "type": "object",
                        "properties": {
                          "name": { "type": "string" },
                          "service": { "type": "string" },
                          "state": { "type": "string" },
                          "status": { "type": "string" },
                          "ports": { "type": "string" }
                        }
                      }
                    }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "502": {
            "description": "SSH 连接或远端命令执行失败",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "post": {
        "tags": ["deployments"],
        "summary": "SSH 无 Agent 节点查询 Compose 容器状态（支持一次性凭据）",
        "description": "通过 POST 请求体传入 instance 及可选一次性 SSH 凭据（避免密钥进入 URL），返回实时 docker compose ps 容器状态。",
        "operationId": "queryNodeSSHComposeStatus",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["instance"],
                "properties": {
                  "instance": { "type": "string" },
                  "auth_type": { "type": "string", "enum": ["key", "password"] },
                  "password": { "type": "string", "writeOnly": true },
                  "private_key_pem": { "type": "string", "writeOnly": true },
                  "passphrase": { "type": "string", "writeOnly": true },
                  "host_key_fp": { "type": "string" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "容器实时状态列表",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "instance": { "type": "string" },
                    "instance_dir": { "type": "string" },
                    "containers": { "type": "array", "items": { "type": "object" } }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "502": {
            "description": "SSH 连接或远端命令执行失败",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/nodes/{id}/ssh-compose/logs": {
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
        "tags": ["deployments"],
        "summary": "SSH 无 Agent 节点查询 Compose 最近日志",
        "description": "通过 SSH 在目标节点的 deploy_root/<instance> 目录执行 docker compose logs --no-color --tail <tail>。使用已存储凭据；ephemeral 节点未提供一次性凭据时返回 400。",
        "operationId": "getNodeSSHComposeLogs",
        "parameters": [
          {
            "name": "instance",
            "in": "query",
            "required": true,
            "description": "实例名",
            "schema": { "type": "string" }
          },
          {
            "name": "tail",
            "in": "query",
            "required": false,
            "description": "日志行数（默认 100，最大 2000）",
            "schema": { "type": "integer", "default": 100 }
          }
        ],
        "responses": {
          "200": {
            "description": "Compose 日志内容",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "instance": { "type": "string" },
                    "instance_dir": { "type": "string" },
                    "logs": { "type": "string" }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "502": {
            "description": "SSH 连接或远端命令执行失败",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "post": {
        "tags": ["deployments"],
        "summary": "SSH 无 Agent 节点查询 Compose 最近日志（支持一次性凭据）",
        "description": "通过 POST 请求体传入 instance、tail 及可选一次性 SSH 凭据，返回脱敏后的最近 docker compose logs 输出。",
        "operationId": "queryNodeSSHComposeLogs",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["instance"],
                "properties": {
                  "instance": { "type": "string" },
                  "tail": { "type": "integer", "default": 100 },
                  "auth_type": { "type": "string", "enum": ["key", "password"] },
                  "password": { "type": "string", "writeOnly": true },
                  "private_key_pem": { "type": "string", "writeOnly": true },
                  "passphrase": { "type": "string", "writeOnly": true },
                  "host_key_fp": { "type": "string" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "Compose 日志内容",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "instance": { "type": "string" },
                    "instance_dir": { "type": "string" },
                    "logs": { "type": "string" }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "502": {
            "description": "SSH 连接或远端命令执行失败",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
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
    "/api/v1/commands": {
      "post": {
        "tags": ["tasks"],
        "summary": "执行临时命令",
        "description": "在一台服务器上执行 argv。策略摘要白名单内的命令免审批，其余消耗 command.exec 批准。不通过 shell 执行。未配置任务服务时返回 501。",
        "operationId": "createCommand",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["node_id", "argv"],
                "properties": {
                  "node_id": { "type": "string" },
                  "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 }
                }
              }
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
          "202": {
            "description": "需要 command.exec 批准",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "该节点已有进行中的临时命令",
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
      },
      "delete": {
        "tags": ["packages"],
        "summary": "删除安装包",
        "description": "删除已导入的安装包。内置包（trust=builtin）返回 400。被部署实例、迁移计划或产品版本引用时返回 409，错误信息列出引用方。成功不删除制品字节。",
        "operationId": "deletePackage",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "安装包已删除" },
          "400": {
            "description": "内置包不可删除",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "包仍被部署、迁移计划或产品版本引用",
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
    "/api/v1/packages/sign": {
      "post": {
        "tags": ["packages"],
        "summary": "分离签名安装包",
        "description": "使用已托管的签名密钥对上传的 .opsx 归档做 ed25519 分离签名。调用者必须已开启 TOTP，并在 totp_code 字段（或请求头 X-TOTP-Code）提供尚未使用过的 6 位动态码。归档不超过 256 MiB。成功时响应体就是签名文件 JSON（v/key_id/sig），Content-Type 为 application/json。Content-Disposition 同时给出 ASCII filename 回退（非 ASCII 主名为 package.sig）和 filename*=UTF-8'' 百分号编码的真实主名（如 发布包.sig）。未登记的 key_id 返回 404。同一动态码不能重复使用。",
        "operationId": "signPackage",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "multipart/form-data": {
              "schema": {
                "type": "object",
                "required": ["archive", "key_id", "totp_code"],
                "properties": {
                  "archive": {
                    "type": "string",
                    "format": "binary",
                    "description": ".opsx 安装包归档（tar.gz），不超过 256 MiB"
                  },
                  "key_id": {
                    "type": "string",
                    "description": "托管签名密钥 ID"
                  },
                  "totp_code": {
                    "type": "string",
                    "description": "6 位 TOTP 动态码；也可通过请求头 X-TOTP-Code 提供"
                  }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "分离签名文件",
            "headers": {
              "Content-Disposition": {
                "description": "attachment; filename=\"<ASCII 回退>.sig\"; filename*=UTF-8''<百分号编码的真实主名>.sig",
                "schema": { "type": "string" }
              }
            },
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PackageSignature" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": {
            "description": "签名密钥不存在",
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
    "/api/v1/packages/validate": {
      "post": {
        "tags": ["packages"],
        "summary": "校验安装包源并预览渲染结果",
        "description": "校验 package.yaml、artifacts.lock、模板与 scripts/templates 路径，并返回渲染后的模板、缺失制品与目标包的占用情况。制品缺失不会让 valid 变为 false，仍返回 200。清单、锁、模板或路径错误（含路径穿越）返回 400，error 为错误文本。存储或上下文失败返回 500。需要 package.read。",
        "operationId": "validatePackage",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/PackageSource" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "预览成功。valid 为 true 时制品仍可能缺失。",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PackageValidation" }
              }
            }
          },
          "400": {
            "description": "清单、锁、模板或路径校验失败",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/packages/build": {
      "post": {
        "tags": ["packages"],
        "summary": "构建安装包，可选 TOTP 签名后下载或导入",
        "description": "用与校验接口相同的源构建确定性 .opsx。mode 为 download 或 import。省略 sign 或 sign 为 null 时不签名。sign.key_id 为空、mode 非法或 JSON 非法返回 400，且不消耗 TOTP。校验失败返回 400，发生在 TOTP 之前。未签名 download 返回 application/gzip，Content-Disposition 为 <id>.opsx。未签名 import 调用导入器：含 scripts/ 的未签名包返回 400（即使允许未签名包），未配置导入器返回 501，覆盖正在使用的包返回 409。签名时先查托管密钥（不存在返回 404，不消耗 TOTP），再校验 totp_code，然后签名。签名 download 返回 application/zip，文件名为 <id>-signed.zip，内含 <id>.opsx 与 <id>.opsx.sig。签名 import 把归档和签名交给导入器；密钥未受信时返回 400，受信时 trust 为 signed，含 scripts/ 且禁止未签名包时也可以成功。正文超过 256 MiB 返回 400。动态码无效或重复使用返回 401。本接口不把公钥写入受信表。审计动作为 package.build。需要 package.upload。",
        "operationId": "buildPackage",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/PackageBuildRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "download 返回归档字节；import 返回已入库的包摘要",
            "headers": {
              "Content-Disposition": {
                "description": "download 时为 attachment; filename=\"<id>.opsx\" 或 \"<id>-signed.zip\"，并带 filename*=UTF-8''",
                "schema": { "type": "string" }
              }
            },
            "content": {
              "application/gzip": {
                "schema": { "type": "string", "format": "binary", "description": "未签名 .opsx（gzip）" }
              },
              "application/zip": {
                "schema": { "type": "string", "format": "binary", "description": "已签名 zip，含 .opsx 与 .opsx.sig" }
              },
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PackageResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": {
            "description": "签名密钥不存在",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "409": {
            "description": "目标包为内置包或正被部署/迁移计划引用，不能覆盖",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "mode=import 且未配置包导入器",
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
        "description": "把每个目标节点切回其 previous release。Agent 路径异步执行 release.switch + 重启 + 就绪等待，立即返回 202 {\"status\":\"rolling_back\"}。SSH 路径同步恢复快照并用旧版探针和运行身份复验；逐节点返回 status 与 error，待核实为 unknown，且不覆写最后确认版本。只有全部节点验证并持久化成功才返回整体 rolled_back。没有任何节点记住 previous 版本/目录时同步返回 409；未知 ID 返回 404。P1 以实例当前包构造回滚步骤（跨包回滚边界留待 P3）。未配置部署服务时返回 501。",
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
    "/api/v1/deployments/{id}/actions": {
      "post": {
        "tags": ["deployments"],
        "summary": "执行部署实例生命周期操作（启动/停止/重启/卸载）",
        "description": "需要 deployment.apply。Compose 卸载还需要 deployment.delete，即使审批关闭也会检查。卸载审批绑定 action、deployment_id、排序去重的实际 node_ids 和 remove_volumes，申请人和审批人均需具备对应部署、环境和节点组权限。旧路径审批须重新申请。仅删除记录使用独立 DELETE 路径。systemd 仅支持启停和重启。",
        "operationId": "deploymentAction",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          { "name": "id", "in": "path", "required": true, "description": "部署实例 ID", "schema": { "type": "string" } },
          { "name": "X-Approval-Id", "in": "header", "description": "第二人批准后由原申请人再次确认，携带匹配的批准 ID 执行一次", "schema": { "type": "string" } }
        ],
        "requestBody": {
          "required": true,
          "content": { "application/json": { "schema": {
            "type": "object",
            "required": ["action"],
            "properties": {
              "action": { "type": "string", "enum": ["start", "stop", "restart", "uninstall"] },
              "node_ids": { "type": "array", "items": { "type": "string" }, "description": "省略时使用所有已登记的部署节点。卸载目标不能为空或包含无效节点" },
              "remove_volumes": { "type": "boolean", "default": false, "description": "卸载时同时删除 Compose 数据卷" },
              "ssh_credentials": { "type": "object", "writeOnly": true, "description": "按节点 ID 提供的临时 SSH 凭据，不写入审批" }
            }
          } } }
        },
        "responses": {
          "200": {
            "description": "逐节点返回。SSH 同步成功后返回 running、stopped 或 uninstalled。Agent 返回 task_id 只表示已提交，需查询任务结果。失败或结果未知保留节点，最后一个节点成功卸载后移除实例。",
            "content": { "application/json": { "schema": {
              "type": "object", "properties": {
                "action": { "type": "string" },
                "deployment_deleted": { "type": "boolean" },
                "results": { "type": "array", "items": { "type": "object", "properties": {
                  "node_id": { "type": "string" }, "task_id": { "type": "string" },
                  "status": { "type": "string" }, "error": { "type": "string" }, "output": { "type": "string" }
                } } }
              }
            } } }
          },
          "202": {
            "description": "等待审批或已批准待申请人确认，尚未派发",
            "content": { "application/json": { "example": {
              "approval_required": true, "id": "approval-id", "operation": "deployment.delete", "status": "pending"
            } } }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": { "description": "审批不匹配、过期、未批准或已使用" }
        }
      }
    },
    "/api/v1/deployments/{id}/sync-status": {
      "post": {
        "tags": ["deployments"],
        "summary": "探测并同步 SSH 部署实例运行状态",
        "description": "通过 SSH 核对目标实例、.opsx/active.json 版本标识、实际镜像和就绪结果后同步台账。单个容器 running 不足以晋升版本。无法识别的旧包保持 unknown（待核实）。候选版本仅在核对通过后写入 current_version 并清空 pending_version。",
        "operationId": "syncDeploymentStatus",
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
          "200": { "description": "同步结果" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" }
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
    "/api/v1/bundles": {
      "get": {
        "tags": ["bundles"],
        "summary": "产品版本列表",
        "description": "返回全部已登记的产品版本（Bundle），每条携带 bundle.yaml 原文（manifest），安装向导从中解析 components/topologies/stages。基于存储直接读取，无需产品服务。",
        "operationId": "listBundles",
        "responses": {
          "200": {
            "description": "产品版本列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/BundleList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/bundles/import": {
      "post": {
        "tags": ["bundles"],
        "summary": "导入离线产品包",
        "description": "multipart 上传离线 bundle tar（字段 bundle）。文件流式写入临时文件，不超过 10 GiB，不把整包读入内存。服务端先校验 SHA256SUMS.sig 与逐文件摘要，再入库制品与已签名安装包；kind: Bundle 的 bundle.yaml 会登记为产品版本。空文件或格式错误返回 400，超过 10 GiB 返回 413。未配置包导入器时返回 501。",
        "operationId": "importBundle",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "multipart/form-data": {
              "schema": {
                "type": "object",
                "required": ["bundle"],
                "properties": {
                  "bundle": {
                    "type": "string",
                    "format": "binary",
                    "description": "离线产品包 .tar，不超过 10 GiB"
                  }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "导入成功。bundle 在 tar 不含 kind: Bundle 清单时为 null。",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/BundleImportResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "413": {
            "description": "上传超过 10 GiB",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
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
    "/api/v1/products": {
      "get": {
        "tags": ["products"],
        "summary": "已安装产品列表",
        "description": "返回全部已安装产品（最新优先），每个产品携带组件滚动状态（components）。未配置产品服务时返回 501。",
        "operationId": "listProducts",
        "responses": {
          "200": {
            "description": "已安装产品列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ProductList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/install": {
      "post": {
        "tags": ["products"],
        "summary": "安装产品",
        "description": "把已登记 Bundle 展开为组件部署并按阶段顺序同步执行（小包秒级；大安装异步化留 P6）。安装前完成全部校验：组件包在库、independent_rollback⇒switch、外部替代有效、拓扑/节点分配、必填参数、网关路由冲突（相同路径阻止，前缀嵌套仅警告）。成功返回 201 裸产品对象；产品名重复 409，Bundle 未登记 404，路由冲突 409，校验或阶段失败 400（阶段失败会保留 failed 产品供诊断）。未配置产品服务时返回 501。",
        "operationId": "installProduct",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/InstallProductRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "安装完成，产品 running",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Product" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "产品名重复或网关路由冲突",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}": {
      "get": {
        "tags": ["products"],
        "summary": "产品详情",
        "description": "返回裸产品对象（含 components 组件滚动状态），与安装响应同形。未知名称返回 404。未配置产品服务时返回 501。",
        "operationId": "getProduct",
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名（Bundle metadata.name）",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "产品对象",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Product" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "delete": {
        "tags": ["products"],
        "summary": "删除产品",
        "description": "删除 failed 或 installing 状态的产品，级联删除其组件部署与组件状态。running/upgrading/awaiting_backup 产品须先卸载（卸载留 P6），返回 409；未知名称 404。未配置产品服务时返回 501。",
        "operationId": "deleteProduct",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "删除成功" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "产品状态不允许删除（仅 failed/installing 可删）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}/upgrade": {
      "post": {
        "tags": ["products"],
        "summary": "升级产品",
        "description": "异步把产品升级到已登记的目标 Bundle 版本：按阶段顺序逐组件升级，失败时按回滚边界（D-31）处理。可选 values 先合并进对应组件部署的存储值，使计划中的新必填参数生效。立即返回 202 {\"status\":\"upgrading\"}，客户端轮询产品状态直至终态（running/failed/awaiting_backup）。缺少 version 返回 400，产品或目标版本未登记 404，非 running/failed 状态 409，values 引用未知或外部替代组件 400。未配置产品服务时返回 501。",
        "operationId": "upgradeProduct",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/UpgradeProductRequest" }
            }
          }
        },
        "responses": {
          "202": {
            "description": "升级已开始（异步）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ProductAccepted" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "产品状态不允许升级",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}/resume": {
      "post": {
        "tags": ["products"],
        "summary": "从失败阶段继续升级",
        "description": "异步从 failed 产品的失败阶段（current_stage）继续升级，已成功阶段不重放；目标版本从组件状态恢复。立即返回 202 {\"status\":\"upgrading\"}。仅 failed 产品可继续（409）；awaiting_backup 须先确认备份（D-35，409）；未知名称 404。未配置产品服务时返回 501。",
        "operationId": "resumeProduct",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "202": {
            "description": "继续升级已开始（异步）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ProductAccepted" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "产品状态不允许继续（非 failed，或等待备份确认）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}/plan": {
      "get": {
        "tags": ["products"],
        "summary": "升级计划预览",
        "description": "零副作用预览升级到目标版本：阶段时间线（回滚边界标记 boundary_after）、组件版本变化、新必填参数、将暂停等待的外部备份与网关路由冲突（冲突在计划中展示而非阻止）。缺少 version 返回 400，产品或版本未登记 404，预检失败 400。未配置产品服务时返回 501。",
        "operationId": "productPlan",
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          },
          {
            "name": "version",
            "in": "query",
            "required": true,
            "description": "目标 Bundle 版本",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "升级计划",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/UpgradePlan" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}/pending-backups": {
      "get": {
        "tags": ["products"],
        "summary": "待确认备份列表",
        "description": "列出 awaiting_backup 产品仍待确认的外部服务备份（组件/外部服务/库名）。仅 awaiting_backup 产品有待确认备份（其他状态 409）；未知名称 404。未配置产品服务时返回 501。",
        "operationId": "pendingBackups",
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "200": {
            "description": "待确认备份列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/PendingBackupsResponse" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "产品不处于 awaiting_backup 状态",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}/confirm-backup": {
      "post": {
        "tags": ["products"],
        "summary": "确认外部备份",
        "description": "记录一个组件的外部备份确认（操作人为会话用户名），全部待确认组件确认后同步继续升级。成功返回 204；缺少 component/backup_id 返回 400，产品或组件不存在 404，状态冲突 409。审计 product.confirm_backup 由本端点写入，params 含 operator/backup_id/component（D-35）。未配置产品服务时返回 501。",
        "operationId": "confirmBackup",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/ConfirmBackupRequest" }
            }
          }
        },
        "responses": {
          "204": { "description": "确认成功（全部确认后升级已继续）" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "产品或组件不处于 awaiting_backup 状态",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/products/{name}/components/{component}/rollback": {
      "post": {
        "tags": ["products"],
        "summary": "单独回滚组件",
        "description": "异步把组件的部署切回其 previous 版本，立即返回 202 {\"status\":\"rolling_back\"}。门控同步预检（D-31）：越过回滚边界后仅 independent_rollback 组件可回滚（409）；外部替代组件、无 previous 版本、非 running/failed 产品同样 409；产品或组件不存在 404。未配置产品服务时返回 501。",
        "operationId": "rollbackProductComponent",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "产品名",
            "schema": { "type": "string" }
          },
          {
            "name": "component",
            "in": "path",
            "required": true,
            "description": "组件名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "202": {
            "description": "回滚已开始（异步）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ProductAccepted" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "回滚门控拒绝（越过边界/无 previous/外部替代/状态不允许）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置产品服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/gateway-routes": {
      "get": {
        "tags": ["gateway-routes"],
        "summary": "自定义网关路由列表",
        "description": "返回全部已登记自定义路由（按名称排序）。空 host 表示默认（同机）网关。未配置网关路由服务时返回 501。",
        "operationId": "listGatewayRoutes",
        "responses": {
          "200": {
            "description": "路由列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/GatewayRouteList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置网关路由服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      },
      "post": {
        "tags": ["gateway-routes"],
        "summary": "登记自定义网关路由",
        "description": "解析 GatewayRoute YAML 清单并登记。与已登记路由 host+path 相同（尾斜杠归一化后）阻止登记（409）；前缀嵌套允许，仅警告并在 201 响应的 warnings 字段返回（需操作人确认，D-32）。名称重复 409，清单无效 400。未配置网关路由服务时返回 501。",
        "operationId": "registerGatewayRoute",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/RegisterGatewayRouteRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "登记成功（嵌套警告随 warnings 返回）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/RegisterGatewayRouteResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "名称重复或相同路径冲突",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置网关路由服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/gateway-routes/{name}": {
      "delete": {
        "tags": ["gateway-routes"],
        "summary": "删除自定义网关路由",
        "description": "删除已登记路由。成功返回 204，未知名称 404。未配置网关路由服务时返回 501。",
        "operationId": "deleteGatewayRoute",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "parameters": [
          {
            "name": "name",
            "in": "path",
            "required": true,
            "description": "路由名",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "删除成功" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置网关路由服务",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          }
        }
      }
    },
    "/api/v1/gateway-routes/check-conflicts": {
      "post": {
        "tags": ["gateway-routes"],
        "summary": "路由冲突检查",
        "description": "把已登记自定义路由与调用方提供的 entries（如部署渲染出的包路由）按 host 两两检查：相同路径（尾斜杠归一化后）为阻止性冲突（nested=false），前缀嵌套仅警告（nested=true）。entries 缺省或为空时只检查已登记路由。未配置网关路由服务时返回 501。",
        "operationId": "checkGatewayRouteConflicts",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/CheckRouteConflictsRequest" }
            }
          }
        },
        "responses": {
          "200": {
            "description": "冲突列表（按来源对排序）",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/CheckRouteConflictsResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "500": { "$ref": "#/components/responses/InternalError" },
          "501": {
            "description": "未配置网关路由服务",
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
      },
      "post": {
        "tags": ["artifacts"],
        "summary": "上传制品",
        "description": "multipart 上传制品字节（字段 file 必填，字段 name 可选）。文件流式落盘，不超过 10 GiB，不把整文件读入内存。name 优先于文件名；同一内容再次上传时保留第一次的名称，deduplicated 为 true。空文件返回 400，超过 10 GiB 返回 413。未配置制品服务时返回 501。",
        "operationId": "uploadArtifact",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "multipart/form-data": {
              "schema": {
                "type": "object",
                "required": ["file"],
                "properties": {
                  "file": {
                    "type": "string",
                    "format": "binary",
                    "description": "制品字节，不超过 10 GiB"
                  },
                  "name": {
                    "type": "string",
                    "description": "制品显示名；省略时使用文件名"
                  }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "制品已保存",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/ArtifactUploadResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "413": {
            "description": "上传超过 10 GiB",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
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
    "/api/v1/artifacts/{sha256}": {
      "parameters": [
        {
          "name": "sha256",
          "in": "path",
          "required": true,
          "description": "制品内容 SHA-256（64 位小写十六进制）。GET/HEAD 下载走 mTLS，不在本管理 API 内。",
          "schema": { "type": "string" }
        }
      ],
      "delete": {
        "tags": ["artifacts"],
        "summary": "删除制品",
        "description": "删除制品元数据与内容文件。摘要格式不合法或制品不存在返回 404。仍被安装包 lock 引用时返回 409，错误信息列出包 ID。未配置制品服务时返回 501。",
        "operationId": "deleteArtifact",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "responses": {
          "204": { "description": "制品已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "制品仍被安装包引用",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/Error" }
              }
            }
          },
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
    "/api/v1/signing-keys": {
      "get": {
        "tags": ["signing-keys"],
        "summary": "托管签名密钥列表",
        "description": "返回全部托管签名密钥的公钥与是否已加入受信表。私钥不会出现在响应中。",
        "operationId": "listSigningKeys",
        "responses": {
          "200": {
            "description": "签名密钥列表",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/SigningKeyList" }
              }
            }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      },
      "post": {
        "tags": ["signing-keys"],
        "summary": "创建托管签名密钥",
        "description": "生成新的 ed25519 密钥，或导入 PKCS#8 PEM 私钥（private_key_pem）。私钥用主密钥密封后保存，响应只含公钥。调用者必须已开启 TOTP，并提供尚未使用过的 6 位 totp_code。auto_trust 为 true 时把公钥写入受信表；该公钥已受信时忽略重复。同一密钥重复创建返回 409。",
        "operationId": "createSigningKey",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/CreateSigningKeyRequest" }
            }
          }
        },
        "responses": {
          "201": {
            "description": "密钥已创建",
            "content": {
              "application/json": {
                "schema": { "$ref": "#/components/schemas/SigningKeyResponse" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "409": {
            "description": "该签名密钥已存在",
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
    "/api/v1/signing-keys/{key_id}": {
      "parameters": [
        {
          "name": "key_id",
          "in": "path",
          "required": true,
          "description": "签名密钥 ID（hex16）",
          "schema": { "type": "string" }
        }
      ],
      "delete": {
        "tags": ["signing-keys"],
        "summary": "删除托管签名密钥",
        "description": "删除密封的私钥。受信表中的公钥保留，因此该密钥已经签过的包仍可验签。totp_code 放在 JSON 正文或请求头 X-TOTP-Code。未开启 TOTP 返回 403，动态码无效或已使用返回 401。",
        "operationId": "deleteSigningKey",
        "security": [
          { "sessionCookie": [], "csrfToken": [] }
        ],
        "requestBody": {
          "required": false,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/StepUpTOTPRequest" }
            }
          }
        },
        "parameters": [
          {
            "name": "X-TOTP-Code",
            "in": "header",
            "required": false,
            "description": "6 位 TOTP 动态码。正文 totp_code 非空时以正文为准。",
            "schema": { "type": "string" }
          }
        ],
        "responses": {
          "204": { "description": "签名密钥已删除，受信公钥仍保留" },
          "400": { "$ref": "#/components/responses/BadRequest" },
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
    "/api/v1/nodes/{id}/installed-apps": {
      "get": {
        "tags": ["nodes"],
        "summary": "查询节点已安装或已推送的应用实例及版本清单",
        "description": "返回 current_version 与 pending_version。仅推包后当前版本保持不变，待装版本单独列出。",
        "operationId": "listNodeInstalledApps",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "{ apps: [...] }" },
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
    "/api/v1/drift": {
      "get": {
        "tags": ["drift"],
        "summary": "列出配置漂移",
        "operationId": "listDrift",
        "parameters": [
          { "name": "deployment_id", "in": "query", "schema": { "type": "string" } },
          { "name": "node_id", "in": "query", "schema": { "type": "string" } },
          { "name": "status", "in": "query", "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "{ drift: [DriftRecord] }，actual_content 已掩码" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "漂移服务未配置" }
        }
      }
    },
    "/api/v1/drift/check-now": {
      "post": {
        "tags": ["drift"],
        "summary": "立即检测漂移",
        "operationId": "checkDriftNow",
        "responses": {
          "202": { "description": "{ status: checking }" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "漂移服务未配置" }
        }
      }
    },
    "/api/v1/drift/{id}": {
      "get": {
        "tags": ["drift"],
        "summary": "读取一条漂移并重渲染期望内容",
        "operationId": "getDrift",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "DriftRecord，含 expected_content 或 expected_hint" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "description": "记录不存在" },
          "501": { "description": "漂移服务未配置" }
        }
      }
    },
    "/api/v1/drift/{id}/accept": {
      "post": {
        "tags": ["drift"],
        "summary": "接受漂移为补丁",
        "operationId": "acceptDrift",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "204": { "description": "已接受" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "description": "记录不存在" },
          "409": { "description": "记录不是 open" },
          "501": { "description": "漂移服务未配置" }
        }
      }
    },
    "/api/v1/drift/{id}/overwrite": {
      "post": {
        "tags": ["drift"],
        "summary": "覆盖回去并重部署",
        "operationId": "overwriteDrift",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "202": { "description": "{ status: overwriting }" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "description": "记录不存在" },
          "501": { "description": "漂移服务未配置" }
        }
      }
    },
    "/api/v1/deployments/{id}/patches": {
      "get": {
        "tags": ["drift"],
        "summary": "列出已接受补丁",
        "operationId": "listPatches",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "200": { "description": "{ patches: [...] }，content 已掩码" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "漂移服务未配置" }
        }
      }
    },
    "/api/v1/deployments/{id}/patches/{path}": {
      "delete": {
        "tags": ["drift"],
        "summary": "删除已接受补丁",
        "operationId": "deletePatch",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
          { "name": "path", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": {
          "204": { "description": "已删除" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "404": { "description": "补丁不存在" },
          "501": { "description": "漂移服务未配置" }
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
    },
    "/api/v1/instance-backups/sources": {
      "get": {
        "tags": ["instance-backups"],
        "summary": "列出权限范围内可备份的 PostgreSQL、MySQL、Redis 和 Nginx 实例",
        "operationId": "listInstanceBackupSources",
        "responses": {
          "200": {
            "description": "按部署、环境和节点组过滤，仅检查台账，执行时再核验实际来源",
            "content": { "application/json": { "schema": {
              "type": "object", "required": ["sources"],
              "properties": { "sources": { "type": "array", "items": {
                "type": "object", "required": ["deployment_id", "name", "node_id", "package_id", "database"],
                "properties": {
                  "deployment_id": { "type": "string" }, "name": { "type": "string" },
                  "node_id": { "type": "string" }, "package_id": { "type": "string" },
                  "database": { "type": "string", "description": "Redis 固定为 all，包含全部逻辑库。Nginx 的 nginx_bind 和 nginx_volume 分别表示站点目录和命名卷，两者均含配置文件。" }
                }
              } } }
            } } }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "description": "缺少 deployment.read 权限" },
          "501": { "description": "未配置实例备份服务" }
        }
      }
    },
    "/api/v1/instance-backups/schedules": {
      "get": {
        "tags": ["instance-backups"],
        "summary": "列出实例备份计划",
        "operationId": "listInstanceBackupSchedules",
        "responses": {
          "200": {
            "description": "实例备份计划列表",
            "content": { "application/json": { "schema": {
              "type": "object", "required": ["schedules", "scheduler_paused"],
              "properties": {
                "schedules": { "type": "array", "items": { "type": "object" } },
                "scheduler_paused": { "type": "boolean", "readOnly": true, "description": "已暂停自动备份和清理，仍可手动执行" }
              }
            } } }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "501": { "description": "未配置实例备份服务" }
        }
      },
      "post": {
        "tags": ["instance-backups"],
        "summary": "创建或更新实例备份计划",
        "operationId": "saveInstanceBackupSchedule",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": { "description": "已保存备份计划" },
          "400": { "description": "参数无效" },
          "409": { "description": "备份位置与业务数据同盘，需要确认" },
          "501": { "description": "未配置实例备份服务" }
        }
      }
    },
    "/api/v1/instance-backups/schedules/{id}": {
      "delete": {
        "tags": ["instance-backups"],
        "summary": "删除实例备份计划",
        "operationId": "deleteInstanceBackupSchedule",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "204": { "description": "已删除" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/instance-backups/schedules/{id}/run": {
      "post": {
        "tags": ["instance-backups"],
        "summary": "立即执行一次实例备份",
        "operationId": "runInstanceBackupSchedule",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": {
            "description": "已生成归档。metadata 仅含部署元数据，不能恢复业务数据。",
            "content": { "application/json": { "schema": {
              "type": "object", "required": ["backup"],
              "properties": { "backup": { "$ref": "#/components/schemas/InstanceBackupView" } }
            } } }
          },
          "400": { "description": "备份失败" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/instance-backups": {
      "get": {
        "tags": ["instance-backups"],
        "summary": "列出实例备份记录",
        "operationId": "listInstanceBackups",
        "responses": {
          "200": {
            "description": "备份记录列表",
            "content": { "application/json": { "schema": {
              "type": "object", "required": ["backups"],
              "properties": { "backups": { "type": "array", "items": { "$ref": "#/components/schemas/InstanceBackupView" } } }
            } } }
          },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/instance-backups/{id}/verify": {
      "post": {
        "tags": ["instance-backups"],
        "summary": "校验实例备份文件完整性",
        "operationId": "verifyInstanceBackup",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "校验通过" },
          "400": { "description": "校验失败" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/instance-backups/{id}/restore": {
      "post": {
        "tags": ["instance-backups"],
        "summary": "双人审批并完成保护备份后，恢复到同实例新库、同节点隔离 Redis 容器或同节点 Nginx 新目录和可选的新卷",
        "operationId": "restoreInstanceBackup",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "parameters": [
          { "in": "path", "name": "id", "required": true, "schema": { "type": "string" } },
          { "in": "header", "name": "X-Approval-Id", "description": "另一人批准后，携带批准 ID 和相同请求体重试", "schema": { "type": "string" } }
        ],
        "requestBody": { "required": true, "content": { "application/json": { "schema": {
          "oneOf": [
            {
              "type": "object", "required": ["target_database"], "additionalProperties": false,
              "properties": { "target_database": { "type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$", "description": "PostgreSQL 最长 63 个字符，MySQL 最长 64 个字符。不得使用源库名或系统库名。", "example": "opsx_check_restore" } }
            },
            {
              "type": "object", "required": ["target_instance"], "additionalProperties": false,
              "properties": { "target_instance": { "type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}$", "description": "仅用于 Redis 整实例恢复，指定隔离实例短名。", "example": "drill-01" } }
            },
            {
              "type": "object", "required": ["target_copy"], "additionalProperties": false,
              "properties": { "target_copy": { "type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}$", "description": "仅用于 Nginx 隔离副本，沿用归档的站点存储类型。", "example": "demo-a" } }
            }
          ]
        } } } },
        "responses": {
          "200": { "description": "已验证新库导入、隔离 Redis 容器加载及重启，或逐项回读 Nginx 隔离副本。Nginx 不自动加载配置或切换流量。", "content": { "application/json": { "schema": {
            "oneOf": [
              {
                "type": "object", "required": ["id", "restored", "target_database"], "additionalProperties": false,
                "properties": {
                  "id": { "type": "string" }, "restored": { "type": "boolean", "enum": [true] },
                  "target_database": { "type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$" }
                }
              },
              {
                "type": "object", "required": ["id", "restored", "target_instance", "container"], "additionalProperties": false,
                "properties": {
                  "id": { "type": "string" }, "restored": { "type": "boolean", "enum": [true] },
                  "target_instance": { "type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}$" },
                  "container": { "type": "string", "pattern": "^opsx-redis-restore-[a-z][a-z0-9-]{0,31}$", "example": "opsx-redis-restore-drill-01" }
                }
              },
              {
                "type": "object", "required": ["id", "restored", "target_copy", "storage", "directory"], "additionalProperties": false,
                "properties": {
                  "id": { "type": "string" }, "restored": { "type": "boolean", "enum": [true] },
                  "target_copy": { "type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}$" },
                  "storage": { "type": "string", "enum": ["bind"] },
                  "directory": { "type": "string", "pattern": "^/var/lib/opsx-app-restores/[a-z][a-z0-9-]{0,31}$" }
                }
              },
              {
                "type": "object", "required": ["id", "restored", "target_copy", "storage", "directory", "volume"], "additionalProperties": false,
                "properties": {
                  "id": { "type": "string" }, "restored": { "type": "boolean", "enum": [true] },
                  "target_copy": { "type": "string", "pattern": "^[a-z][a-z0-9-]{0,31}$" },
                  "storage": { "type": "string", "enum": ["volume"] },
                  "directory": { "type": "string", "pattern": "^/var/lib/opsx-app-restores/[a-z][a-z0-9-]{0,31}$" },
                  "volume": { "type": "string", "pattern": "^opsx-app-restore-[a-z][a-z0-9-]{0,31}$" }
                }
              }
            ]
          } } } },
          "202": { "description": "等待另一人批准或携带已批准的 ID 重试", "content": { "application/json": { "example": {
            "id": "approval-id", "approval_required": true, "operation": "instance.restore", "status": "pending"
          } } } },
          "400": { "description": "目标无效、已存在或恢复失败。请核查是否残留目标库、容器、目录或命名卷。批准已消费时须重新申请。" },
          "403": { "description": "申请人或审批人无相应权限" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "409": {
            "description": "批准不可用，或归档仅含部署元数据（metadata_only，不创建审批）。",
            "content": { "application/json": { "schema": {
              "type": "object", "required": ["error"],
              "properties": { "error": { "type": "string" }, "code": { "type": "string", "example": "metadata_only" } }
            } } }
          }
        }
      }
    },
    "/api/v1/separation": {
      "get": {
        "tags": ["security"],
        "summary": "查询三权分立状态",
        "operationId": "getSeparationStatus",
        "responses": {
          "200": { "description": "三权分立开关状态" }
        }
      }
    },
    "/api/v1/license/import": {
      "post": {
        "tags": ["license"],
        "summary": "导入签名授权文件",
        "operationId": "importLicense",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": { "description": "导入成功" },
          "400": { "description": "签名或授权文件无效" }
        }
      }
    },
    "/api/v1/license/activation-request": {
      "get": {
        "tags": ["license"],
        "summary": "导出站点签名激活请求",
        "operationId": "exportLicenseActivationRequest",
        "responses": {
          "200": { "description": "激活请求 JSON" },
          "501": { "description": "未配置站点 CA" }
        }
      }
    },
    "/api/v1/port-forwards": {
      "get": {
        "tags": ["port-forwards"],
        "summary": "列出当前活跃的控制面端口转发",
        "operationId": "listPortForwards",
        "responses": {
          "200": { "description": "活跃转发列表与节点策略状态" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" }
        }
      },
      "post": {
        "tags": ["port-forwards"],
        "summary": "在控制面开启一条到远端节点的 TCP 端口转发",
        "operationId": "createPortForward",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": { "description": "已开启端口转发" },
          "400": { "description": "参数错误或监听失败" },
          "503": { "description": "目标节点离线" }
        }
      }
    },
    "/api/v1/port-forwards/{id}": {
      "delete": {
        "tags": ["port-forwards"],
        "summary": "停止并移除一条端口转发",
        "operationId": "deletePortForward",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "204": { "description": "已停止" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/nodes/{id}/port-forward/ws": {
      "get": {
        "tags": ["port-forwards"],
        "summary": "CLI 端口转发 WebSocket 字节流桥接",
        "operationId": "openPortForwardWS",
        "responses": {
          "101": { "description": "WebSocket 切换成功" },
          "403": { "description": "节点本地策略拒绝" },
          "502": { "description": "远端目标端口连接失败" },
          "503": { "description": "目标节点离线" }
        }
      }
    },
    "/api/v1/ssh-tunnels": {
      "get": {
        "tags": ["ssh-tunnels"],
        "summary": "列出活跃的 SSH 反向接入隧道",
        "operationId": "listSSHTunnels",
        "responses": {
          "200": { "description": "隧道列表" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" }
        }
      },
      "post": {
        "tags": ["ssh-tunnels"],
        "summary": "建立一条到远端云主机的 SSH 反向隧道（映射本机控制面到远端 127.0.0.1）",
        "operationId": "createSSHTunnel",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": { "description": "隧道已连接" },
          "400": { "description": "SSH 连接或认证失败" }
        }
      }
    },
    "/api/v1/ssh-tunnels/{id}": {
      "delete": {
        "tags": ["ssh-tunnels"],
        "summary": "关闭并移除一条 SSH 反向隧道",
        "operationId": "deleteSSHTunnel",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "204": { "description": "已关闭" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/ssh-tunnels/bootstrap": {
      "post": {
        "tags": ["ssh-tunnels"],
        "summary": "通过 SSH 一键上传、安装并纳管 opsx-agent（可选自动挂载反向隧道）",
        "operationId": "bootstrapSSHAgent",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "安装并启动完成" },
          "400": { "description": "连接、上传或安装步骤失败" }
        }
      }
    },
    "/api/v1/registries": {
      "get": {
        "tags": ["registries"],
        "summary": "列出已配置的外部容器镜像仓库（如华为云 SWR / Harbor）",
        "operationId": "listRegistries",
        "security": [{ "sessionCookie": [] }],
        "responses": {
          "200": { "description": "镜像仓库列表（不含明文密码）" }
        }
      },
      "post": {
        "tags": ["registries"],
        "summary": "新增外部容器镜像仓库凭证（主密钥加密保存）",
        "operationId": "createRegistry",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": { "description": "已创建" },
          "400": { "$ref": "#/components/responses/BadRequest" }
        }
      }
    },
    "/api/v1/registries/{id}": {
      "put": {
        "tags": ["registries"],
        "summary": "更新外部容器镜像仓库配置",
        "operationId": "updateRegistry",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "已更新" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      },
      "delete": {
        "tags": ["registries"],
        "summary": "删除外部容器镜像仓库配置",
        "operationId": "deleteRegistry",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "204": { "description": "已删除" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/registries/{id}/test": {
      "post": {
        "tags": ["registries"],
        "summary": "测试外部容器镜像仓库连通性与认证",
        "operationId": "testRegistry",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "测试结果" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/catalog/apps": {
      "post": {
        "tags": ["catalog"],
        "summary": "在应用商店快速创建自定义 Docker Compose 应用",
        "operationId": "createCatalogApp",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "201": { "description": "已创建" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "409": { "description": "同版本应用已存在" }
        }
      }
    },
    "/api/v1/catalog/apps/{id}": {
      "get": {
        "tags": ["catalog"],
        "summary": "获取应用商店应用的编辑详情（含预检条件、package.yaml 与模板）",
        "operationId": "getCatalogApp",
        "security": [{ "sessionCookie": [] }],
        "responses": {
          "200": { "description": "应用编辑详情" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      },
      "put": {
        "tags": ["catalog"],
        "summary": "在线编辑应用商店应用的展示信息、预检条件、package.yaml 或模板",
        "operationId": "updateCatalogApp",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "更新后的应用编辑详情" },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/catalog/apps/{id}/delivery-bundle": {
      "post": {
        "tags": ["catalog"],
        "summary": "导出单应用自包含交付包（含 docker-compose.yml、配置、可选离线镜像、生命周期脚本与 SHA256SUMS）",
        "description": "受 allowed_delivery_modes 中的 export_bundle 策略约束。构建完成并缓冲至临时文件后再输出 HTTP 200 application/gzip 下载流，避免打包或拉取镜像失败时输出损坏归档。响应头附带 Content-Disposition、X-Opsx-Bundle-Files 与 X-Opsx-Bundle-Images。",
        "operationId": "exportDeliveryBundle",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "parameters": [
          {
            "name": "id",
            "in": "path",
            "required": true,
            "description": "包 ID（name-version-revision）",
            "schema": { "type": "string" }
          }
        ],
        "requestBody": {
          "required": false,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "instance": { "type": "string", "description": "实例名（可选，默认使用包名）" },
                  "arch": { "type": "string", "description": "目标架构（默认 amd64，支持 amd64/arm64/loong64）" },
                  "params": { "type": "object", "additionalProperties": true, "description": "覆盖应用参数" },
                  "include_images": { "type": "boolean", "description": "是否打包离线容器镜像（默认 true）" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "<instance>-<version>-<arch>-delivery.tar.gz 自包含交付包流",
            "headers": {
              "Content-Disposition": { "schema": { "type": "string" } },
              "X-Opsx-Bundle-Files": { "schema": { "type": "integer" } },
              "X-Opsx-Bundle-Images": { "schema": { "type": "integer" } }
            },
            "content": {
              "application/gzip": {
                "schema": { "type": "string", "format": "binary" }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/api/v1/packages/push-bundle": {
      "post": {
        "tags": ["packages"],
        "summary": "仅分发交付包到目标 SSH 主机（不远端执行 install.sh 或 docker）",
        "description": "受 allowed_delivery_modes 中的 push_bundle 策略约束。校验所有目标节点在调用者分组范围内、已配置 SSH 连接且具备托管或一次性凭证，校验 target_dir 合法（拒绝相对路径、..、控制字符及根目录 /），按架构构建一次交付包并通过 SHA-256 哈希跳过增量上传至目标主机，返回每节点上传摘要与现场运维执行命令 run_command。",
        "operationId": "pushDeliveryBundle",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["package_id"],
                "properties": {
                  "package_id": { "type": "string" },
                  "node_ids": { "type": "array", "items": { "type": "string" } },
                  "group": { "type": "string" },
                  "instance": { "type": "string" },
                  "arch": { "type": "string" },
                  "params": { "type": "object", "additionalProperties": true },
                  "include_images": { "type": "boolean" },
                  "target_dir": { "type": "string", "description": "远端绝对目标目录（禁止 /、..、控制字符）" },
                  "ssh_credentials": { "type": "object", "additionalProperties": { "type": "object" }, "description": "按 node_id 提供的一次性 SSH 凭证，不落库、不进审计日志" }
                }
              }
            }
          }
        },
        "responses": {
          "200": {
            "description": "每节点分发结果",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "results": {
                      "type": "array",
                      "items": {
                        "type": "object",
                        "properties": {
                          "node_id": { "type": "string" },
                          "hostname": { "type": "string" },
                          "remote_dir": { "type": "string" },
                          "uploaded_files": { "type": "array", "items": { "type": "string" } },
                          "skipped_files": { "type": "array", "items": { "type": "string" } },
                          "run_command": { "type": "string" },
                          "error": { "type": "string" }
                        }
                      }
                    }
                  }
                }
              }
            }
          },
          "400": { "$ref": "#/components/responses/BadRequest" },
          "401": { "$ref": "#/components/responses/Unauthorized" },
          "403": { "$ref": "#/components/responses/Forbidden" },
          "404": { "$ref": "#/components/responses/NotFound" },
          "500": { "$ref": "#/components/responses/InternalError" }
        }
      }
    },
    "/mcp": {
      "post": {
        "tags": ["store"],
        "summary": "opsx 应用商店内置 MCP Server（Streamable HTTP JSON-RPC 2.0，支持 store.submit Bearer Token）",
        "operationId": "storeMCP",
        "security": [{ "bearerToken": [] }],
        "responses": {
          "200": { "description": "JSON-RPC 2.0 响应" },
          "202": { "description": "通知已接收" },
          "401": { "$ref": "#/components/responses/Unauthorized" }
        }
      }
    },
    "/api/v1/store/spec": {
      "get": {
        "tags": ["store"],
        "summary": "获取应用商店提交规范与示例",
        "operationId": "getStoreSpec",
        "security": [{ "sessionCookie": [] }, { "bearerToken": [] }],
        "responses": {
          "200": { "description": "提交规范" }
        }
      }
    },
    "/api/v1/store/submissions": {
      "get": {
        "tags": ["store"],
        "summary": "列出应用提交与审核记录",
        "operationId": "listStoreSubmissions",
        "security": [{ "sessionCookie": [] }, { "bearerToken": [] }],
        "responses": {
          "200": { "description": "提交列表" }
        }
      },
      "post": {
        "tags": ["store"],
        "summary": "提交新应用版本进入人工审核队列",
        "operationId": "createStoreSubmission",
        "security": [{ "sessionCookie": [], "csrfToken": [] }, { "bearerToken": [] }],
        "responses": {
          "201": { "description": "已提交待审核" },
          "400": { "$ref": "#/components/responses/BadRequest" }
        }
      }
    },
    "/api/v1/store/submissions/validate": {
      "post": {
        "tags": ["store"],
        "summary": "预校验应用清单、Compose 编排与安全规则",
        "operationId": "validateStoreSubmission",
        "security": [{ "sessionCookie": [], "csrfToken": [] }, { "bearerToken": [] }],
        "responses": {
          "200": { "description": "校验报告" }
        }
      }
    },
    "/api/v1/store/submissions/{id}": {
      "get": {
        "tags": ["store"],
        "summary": "查询单个应用提交单详情",
        "operationId": "getStoreSubmission",
        "security": [{ "sessionCookie": [] }, { "bearerToken": [] }],
        "responses": {
          "200": { "description": "提交详情" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/store/submissions/{id}/approve": {
      "post": {
        "tags": ["store"],
        "summary": "管理员批准应用提交并上架到应用商店（可选自动签名）",
        "operationId": "approveStoreSubmission",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "已批准并上架" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/store/submissions/{id}/reject": {
      "post": {
        "tags": ["store"],
        "summary": "管理员驳回应用提交并填写驳回原因",
        "operationId": "rejectStoreSubmission",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "已驳回" },
          "404": { "$ref": "#/components/responses/NotFound" }
        }
      }
    },
    "/api/v1/store/offline/export": {
      "post": {
        "tags": ["store"],
        "summary": "导出离线应用商店交付包（可选跨架构拉取容器镜像与附带离线版 opsx 安装器）",
        "operationId": "exportOfflineStore",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": ".opsx-store.tar.gz 或 opsx-offline-<arch>.tar.gz 归档流" },
          "400": { "$ref": "#/components/responses/BadRequest" }
        }
      }
    },
    "/api/v1/store/offline/import": {
      "post": {
        "tags": ["store"],
        "summary": "私有化现场导入离线应用商店交付包（校验 SHA256SUMS 并自动去重导入制品与应用元数据）",
        "operationId": "importOfflineStore",
        "security": [{ "sessionCookie": [], "csrfToken": [] }],
        "responses": {
          "200": { "description": "导入结果摘要" },
          "400": { "$ref": "#/components/responses/BadRequest" }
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
      "InstanceBackupView": {
        "type": "object",
        "description": "来源与存储类型按生成时记录。旧记录缺失的字段为空字符串，大小未知时为 0。",
        "required": ["id", "schedule_id", "kind", "deployment_id", "node_id", "package_id", "database", "dest_kind", "size_bytes", "path", "sha256", "storage_format", "stored_bytes", "stored_sha256", "created_at"],
        "properties": {
          "id": { "type": "string" },
          "schedule_id": { "type": "string" },
          "kind": { "type": "string", "enum": ["metadata", "postgres_custom", "mysql_sql", "redis_rdb", "app_tar"] },
          "deployment_id": { "type": "string" },
          "node_id": { "type": "string" },
          "package_id": { "type": "string" },
          "database": { "type": "string", "description": "Redis 固定为 all，包含全部逻辑库。Nginx 的 nginx_bind 和 nginx_volume 分别表示站点目录和命名卷，两者均含配置文件。" },
          "dest_kind": { "type": "string" },
          "size_bytes": { "type": "integer", "format": "int64", "description": "原文长度（字节）" },
          "path": { "type": "string" },
          "sha256": { "type": "string", "description": "原文 SHA-256" },
          "storage_format": { "type": "string", "readOnly": true, "description": "plain_v0 为历史明文或部署元数据，sealed_v1 为加密业务归档。未知格式仅可查看。" },
          "stored_bytes": { "type": "integer", "format": "int64", "readOnly": true, "description": "密文文件长度（字节），plain_v0 为 0" },
          "stored_sha256": { "type": "string", "readOnly": true, "description": "密文文件 SHA-256，plain_v0 为空字符串" },
          "created_at": { "type": "string", "format": "date-time" }
        }
      },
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
      "NodeSSHView": {
        "type": "object",
        "description": "脱敏后的节点 SSH 配置视图，永不返回密码、私钥或密文字节",
        "properties": {
          "host": { "type": "string" },
          "port": { "type": "integer" },
          "user": { "type": "string" },
          "auth_type": { "type": "string", "enum": ["key", "password"] },
          "credential_mode": { "type": "string", "enum": ["stored", "ephemeral"] },
          "has_credential": { "type": "boolean" },
          "host_key_fp": { "type": "string" },
          "deploy_root": { "type": "string" }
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
          "created_at": { "type": "string", "format": "date-time" },
          "access_mode": { "type": "string", "enum": ["agent", "ssh"] },
          "ssh": { "$ref": "#/components/schemas/NodeSSHView" }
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
      "PackageSource": {
        "type": "object",
        "required": ["manifest", "lock"],
        "properties": {
          "manifest": { "type": "string", "description": "package.yaml 原文" },
          "lock": { "type": "string", "description": "artifacts.lock 原文" },
          "templates": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "模板成员，键必须以 templates/ 开头"
          },
          "scripts": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "脚本成员，键必须以 scripts/ 开头"
          }
        }
      },
      "PackageBuildSign": {
        "type": "object",
        "required": ["key_id", "totp_code"],
        "properties": {
          "key_id": { "type": "string", "description": "托管签名密钥 ID。空字符串返回 400，且不消耗 TOTP" },
          "totp_code": { "type": "string", "description": "6 位 TOTP 动态码。无效或已使用返回 401" }
        }
      },
      "PackageBuildRequest": {
        "type": "object",
        "required": ["manifest", "lock", "mode"],
        "properties": {
          "manifest": { "type": "string", "description": "package.yaml 原文" },
          "lock": { "type": "string", "description": "artifacts.lock 原文" },
          "templates": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "模板成员，键必须以 templates/ 开头"
          },
          "scripts": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "脚本成员，键必须以 scripts/ 开头"
          },
          "mode": {
            "type": "string",
            "enum": ["download", "import"],
            "description": "download 返回字节；import 写入包库"
          },
          "sign": { "$ref": "#/components/schemas/PackageBuildSign", "description": "省略或 null 表示不签名" }
        }
      },
      "PackageUsage": {
        "type": "object",
        "required": ["deployments", "adoptions", "bundles"],
        "properties": {
          "deployments": { "type": "array", "items": { "type": "string" } },
          "adoptions": { "type": "array", "items": { "type": "string" } },
          "bundles": { "type": "array", "items": { "type": "string" } }
        }
      },
      "PackageValidation": {
        "type": "object",
        "required": ["valid", "target_id", "errors", "missing_artifacts", "rendered_templates", "has_scripts", "existing_status", "used_by"],
        "properties": {
          "valid": { "type": "boolean", "description": "清单、锁、模板与路径均通过时为 true。缺失制品不改变该值" },
          "target_id": { "type": "string", "description": "目标包 ID（name-version-revision）；清单无法解析时为空" },
          "errors": { "type": "array", "items": { "type": "string" } },
          "missing_artifacts": { "type": "array", "items": { "type": "string" }, "description": "锁中引用但库里没有的制品 SHA-256" },
          "rendered_templates": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "渲染后的模板正文"
          },
          "has_scripts": { "type": "boolean" },
          "existing_status": {
            "type": "string",
            "enum": ["none", "replaceable", "in_use", "builtin"],
            "description": "目标包在库中的状态"
          },
          "used_by": { "$ref": "#/components/schemas/PackageUsage" }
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
          "pending_version": { "type": "string", "description": "已推送但尚未核实生效的待装版本；无则为空" },
          "status": {
            "type": "string",
            "enum": ["pending", "deploying", "running", "stopped", "pushed", "failed", "rolled_back", "unknown"]
          },
          "lifecycle_task_id": { "type": "string", "description": "关联的 Agent 生命周期任务 ID" },
          "lifecycle_action": { "type": "string", "enum": ["start", "stop", "restart", "uninstall"] },
          "lifecycle_status": { "type": "string", "description": "任务进度，与节点已确认的运行状态分别展示" },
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
      "Bundle": {
        "type": "object",
        "description": "一个已登记产品版本；manifest 为 bundle.yaml 原文，安装向导从中解析 components/topologies/stages",
        "properties": {
          "name": { "type": "string" },
          "version": { "type": "string" },
          "created_at": { "type": "string", "format": "date-time" },
          "manifest": { "type": "string", "description": "bundle.yaml 原文" }
        }
      },
      "BundleList": {
        "type": "object",
        "required": ["bundles"],
        "properties": {
          "bundles": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/Bundle" }
          }
        }
      },
      "ProductComponent": {
        "type": "object",
        "description": "产品内一个组件的滚动状态",
        "properties": {
          "component": { "type": "string" },
          "deployment_id": { "type": "string", "description": "组件部署 ID；外部替代组件为空" },
          "current_version": { "type": "string" },
          "previous_version": { "type": "string", "description": "升级前的版本（回滚目标）；未升级或已回滚为空" },
          "status": {
            "type": "string",
            "enum": ["pending", "deploying", "running", "failed", "rolled_back", "awaiting_backup"]
          }
        }
      },
      "Product": {
        "type": "object",
        "description": "已安装产品（install/get 裸对象返回，list 包装在 products 数组内）",
        "properties": {
          "name": { "type": "string" },
          "bundle_version": { "type": "string", "description": "当前 Bundle 版本；升级全成功才推进" },
          "topology": { "type": "string" },
          "status": {
            "type": "string",
            "enum": ["installing", "running", "upgrading", "awaiting_backup", "failed"]
          },
          "current_stage": { "type": "string", "description": "执行中/失败的阶段名；健康时为空" },
          "error": { "type": "string", "description": "失败原因；健康时为空" },
          "created_at": { "type": "string", "format": "date-time" },
          "updated_at": { "type": "string", "format": "date-time" },
          "components": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/ProductComponent" }
          },
          "values": { "type": "object", "description": "安装时的组件参数值（解析后的 JSON 对象）" },
          "bindings": { "type": "object", "description": "安装时的绑定覆盖（解析后的 JSON 对象）" },
          "replacements": { "type": "object", "description": "组件 → 外部服务替代映射（解析后的 JSON 对象）" },
          "placement": { "type": "object", "description": "组件 → 节点分配（解析后的 JSON 对象）" }
        }
      },
      "ProductList": {
        "type": "object",
        "required": ["products"],
        "properties": {
          "products": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/Product" }
          }
        }
      },
      "InstallProductRequest": {
        "type": "object",
        "required": ["bundle", "version", "topology"],
        "properties": {
          "bundle": { "type": "string", "description": "已登记 Bundle 名" },
          "version": { "type": "string", "description": "Bundle 版本" },
          "topology": { "type": "string", "description": "规模拓扑（single/small/medium，须为 Bundle 声明的拓扑）" },
          "placement": {
            "type": "object",
            "additionalProperties": { "type": "array", "items": { "type": "string" } },
            "description": "可选：组件 → 节点 ID 列表，覆盖拓扑自动分配（节点须已登记）"
          },
          "replacements": {
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": "可选：replaceable_by_external 组件 → 已登记外部服务名"
          },
          "values": {
            "type": "object",
            "additionalProperties": { "type": "object" },
            "description": "可选：组件 → 参数值（必填参数无默认/生成器时须提供）"
          },
          "bindings": {
            "type": "object",
            "additionalProperties": {
              "type": "object",
              "additionalProperties": { "type": "string" }
            },
            "description": "可选：组件 → 绑定覆盖（依赖名 → 目标名）"
          }
        }
      },
      "UpgradeProductRequest": {
        "type": "object",
        "required": ["version"],
        "properties": {
          "version": { "type": "string", "description": "目标 Bundle 版本（须已登记）" },
          "values": {
            "type": "object",
            "additionalProperties": { "type": "object" },
            "description": "可选：组件 → 参数值，升级前合并进组件部署的存储值（计划的新必填参数由此填值生效）"
          }
        }
      },
      "ProductAccepted": {
        "type": "object",
        "required": ["status"],
        "properties": {
          "status": {
            "type": "string",
            "enum": ["upgrading", "rolling_back"],
            "description": "异步操作已受理；客户端轮询产品/组件状态直至终态"
          }
        }
      },
      "ConfirmBackupRequest": {
        "type": "object",
        "required": ["component", "backup_id"],
        "properties": {
          "component": { "type": "string", "description": "待确认备份的组件名" },
          "backup_id": { "type": "string", "description": "客户备份标识（记入审计）" }
        }
      },
      "BackupRequest": {
        "type": "object",
        "description": "升级须暂停等待确认的一个外部数据库备份（D-35）",
        "properties": {
          "component": { "type": "string" },
          "external_service": { "type": "string" },
          "database": { "type": "string", "description": "外部服务 outputs.database，缺省回退组件名" }
        }
      },
      "PendingBackupsResponse": {
        "type": "object",
        "required": ["backups"],
        "properties": {
          "backups": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/BackupRequest" }
          }
        }
      },
      "PlanComponent": {
        "type": "object",
        "description": "一个组件的升级预览",
        "properties": {
          "component": { "type": "string" },
          "from_version": { "type": "string" },
          "to_version": { "type": "string" },
          "independent_rollback": { "type": "boolean" },
          "rollback": { "type": "string", "description": "包升级回滚策略（缺省 switch）；外部替代组件为空" },
          "new_required_params": {
            "type": "array",
            "items": { "type": "string" },
            "description": "新包必填且无默认/生成器、当前值也未提供的参数"
          },
          "backups": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/BackupRequest" },
            "description": "升级将暂停等待的外部备份（无则空数组）"
          }
        }
      },
      "PlanStage": {
        "type": "object",
        "description": "升级时间线的一个阶段",
        "properties": {
          "name": { "type": "string" },
          "components": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/PlanComponent" }
          },
          "boundary_after": { "type": "boolean", "description": "回滚边界位于该阶段之后（D-31）" }
        }
      },
      "RouteConflict": {
        "type": "object",
        "description": "同 host 上两条路由的重叠（D-32）：nested=false 相同路径（阻止），nested=true 前缀嵌套（警告）",
        "properties": {
          "a": { "type": "string", "description": "冲突来源（字典序在前）" },
          "b": { "type": "string" },
          "nested": { "type": "boolean" }
        }
      },
      "UpgradePlan": {
        "type": "object",
        "description": "零副作用升级预览",
        "properties": {
          "product": { "type": "string" },
          "from_version": { "type": "string" },
          "to_version": { "type": "string" },
          "stages": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/PlanStage" }
          },
          "route_conflicts": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/RouteConflict" },
            "description": "升级后路由集的冲突（仅展示，不阻止计划）"
          }
        }
      },
      "GatewayRoute": {
        "type": "object",
        "description": "已登记自定义网关路由；空 host 表示默认（同机）网关",
        "properties": {
          "name": { "type": "string" },
          "host": { "type": "string" },
          "path": { "type": "string" },
          "port": { "type": "integer" },
          "upstream": { "type": "string" },
          "created_at": { "type": "string", "format": "date-time" },
          "updated_at": { "type": "string", "format": "date-time" }
        }
      },
      "GatewayRouteList": {
        "type": "object",
        "required": ["gateway_routes"],
        "properties": {
          "gateway_routes": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/GatewayRoute" }
          }
        }
      },
      "RegisterGatewayRouteRequest": {
        "type": "object",
        "required": ["manifest"],
        "properties": {
          "manifest": { "type": "string", "description": "GatewayRoute 清单 YAML 原文（kind: GatewayRoute）" }
        }
      },
      "RegisterGatewayRouteResponse": {
        "type": "object",
        "required": ["warnings"],
        "properties": {
          "warnings": {
            "type": "array",
            "items": { "type": "string" },
            "description": "前缀嵌套警告（需操作人确认）；无重叠时为空数组"
          }
        }
      },
      "RouteEntry": {
        "type": "object",
        "description": "参与冲突检查的一条路由；空 host 表示默认网关，source 为组件名或自定义路由名",
        "properties": {
          "host": { "type": "string" },
          "path": { "type": "string" },
          "source": { "type": "string" }
        }
      },
      "CheckRouteConflictsRequest": {
        "type": "object",
        "properties": {
          "entries": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/RouteEntry" },
            "description": "额外参与检查的路由（缺省/空则只检查已登记路由）"
          }
        }
      },
      "CheckRouteConflictsResponse": {
        "type": "object",
        "required": ["conflicts"],
        "properties": {
          "conflicts": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/RouteConflict" }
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
      "PackageSignature": {
        "type": "object",
        "description": "分离签名文件",
        "required": ["v", "key_id", "sig"],
        "properties": {
          "v": { "type": "integer", "description": "签名文件版本，当前为 1" },
          "key_id": { "type": "string", "description": "签名公钥 ID" },
          "sig": { "type": "string", "description": "对归档 SHA-256 的 ed25519 签名，标准 base64" }
        }
      },
      "ArtifactUploadResponse": {
        "type": "object",
        "required": ["artifact", "deduplicated"],
        "properties": {
          "artifact": { "$ref": "#/components/schemas/ArtifactMeta" },
          "deduplicated": {
            "type": "boolean",
            "description": "相同内容此前已存在时为 true"
          }
        }
      },
      "BundleImportResponse": {
        "type": "object",
        "required": ["bundle", "packages"],
        "properties": {
          "bundle": {
            "nullable": true,
            "description": "登记的产品版本；tar 不含 kind: Bundle 清单时为 null",
            "type": "object",
            "properties": {
              "name": { "type": "string" },
              "version": { "type": "string" }
            }
          },
          "packages": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/PackageSummary" }
          }
        }
      },
      "SigningKey": {
        "type": "object",
        "required": ["key_id", "name", "pubkey_pem", "trusted", "created_at"],
        "properties": {
          "key_id": { "type": "string", "description": "hex(sha256(公钥)[:8])" },
          "name": { "type": "string" },
          "pubkey_pem": { "type": "string", "description": "PEM（PKIX PUBLIC KEY）编码的 ed25519 公钥" },
          "trusted": { "type": "boolean", "description": "公钥是否已在受信表中" },
          "created_at": { "type": "string", "format": "date-time" }
        }
      },
      "SigningKeyList": {
        "type": "object",
        "required": ["keys"],
        "properties": {
          "keys": {
            "type": "array",
            "items": { "$ref": "#/components/schemas/SigningKey" }
          }
        }
      },
      "SigningKeyResponse": {
        "type": "object",
        "required": ["key"],
        "properties": {
          "key": { "$ref": "#/components/schemas/SigningKey" }
        }
      },
      "CreateSigningKeyRequest": {
        "type": "object",
        "required": ["name", "totp_code"],
        "properties": {
          "name": { "type": "string", "description": "密钥名称" },
          "totp_code": { "type": "string", "description": "6 位 TOTP 动态码" },
          "private_key_pem": {
            "type": "string",
            "description": "可选。PKCS#8 PEM 私钥；省略时由服务端生成密钥对"
          },
          "auto_trust": {
            "type": "boolean",
            "description": "为 true 时把公钥加入受信表"
          }
        }
      },
      "StepUpTOTPRequest": {
        "type": "object",
        "properties": {
          "totp_code": { "type": "string", "description": "6 位 TOTP 动态码" }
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
