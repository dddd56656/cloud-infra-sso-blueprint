# cloud-infra-sso-blueprint

**纯标准库 SSO 认证（HS256 JWT / PBKDF2 / Refresh 轮换 / 多租户 RBAC）+ SQLite 事务外盒幂等同步引擎 + 企业级内网 CI/CD（K8s / Helm / Jenkins / Harbor / MySQL PXC）与 Spring Cloud / GIS / 多端架构蓝图。**

> 作者：**苏炜炜** | 许可：[MIT](./LICENSE)
> 仓库定位：个人可验证开源工程蓝图，对应履历中 **模块一（#1–#4）** 与 **模块二（#1–#4）** 的工程经验梳理。

---

## 1. 诚实边界说明：哪些已在本机实跑验证 vs 哪些为参考蓝图

| 类别 | 包含内容 | 本机验证状态 |
| :--- | :--- | :--- |
| **可运行核心 (`platform_core/`)** | HS256 JWT 签发/验签/过期/吊销黑名单、Refresh 轮换与重放检测、加盐 `PBKDF2-HMAC-SHA256`、多租户/跨部门 RBAC 矩阵、SQLite Transactional Outbox + 幂等键 + 指数退避重试 + 订单状态机、`http.server` API 网关 Mock（含 `知远` `/api/nasa/apod` 离线契约） | **✅ Python 3.11.5 零第三方依赖实跑通过**（13/13 `unittest` + `demo` 全链路冒烟） |
| **基础设施清单 (`infra/`)** | K8s（Namespace / ConfigMap / Deployment / Service / Ingress / HPA）、Helm v2 Chart、Jenkinsfile（Build → Test → Harbor Push → Helm Rollout → Rollback）、3 节点 PXC 8.0 Compose 拓扑、Harbor 离线部署手册 | **✅ PyYAML 语法/结构/模板渲染校验通过**（未在本机启动真实 K8s / Jenkins / Harbor / PXC 集群） |
| **架构与部署手册 (`docs/`)** | 内网 CI/CD 分步手册、PXC/MSSQL 高可用容灾指南、Spring Cloud（Nacos/Eureka + RocketMQ + Redis + MongoDB + Netty-SocketIO）+ GeoScene 麒麟封网核对清单 + React/Zustand/Vite & Flutter Clean Architecture `go-router` 蓝图 | **📄 参考文档与部署 SOP** |

---

## 2. 履历模块 1:1 映射

- **模块一 #1** 企业级全封闭 CI/CD 流水线 → [infra/k8s/](./infra/k8s/)、[infra/helm/app-chart/](./infra/helm/app-chart/)、[infra/jenkins/Jenkinsfile](./infra/jenkins/Jenkinsfile)、[infra/harbor/offline-install-guide.md](./infra/harbor/offline-install-guide.md)、[docs/INFRA_CICD_STEPS.md](./docs/INFRA_CICD_STEPS.md)
- **模块一 #2** 高可用数据库集群（PXC / MSSQL） → [infra/pxc/docker-compose.pxc.yml](./infra/pxc/docker-compose.pxc.yml)、[infra/pxc/README.md](./infra/pxc/README.md)、[docs/PXC_HA_GUIDE.md](./docs/PXC_HA_GUIDE.md)
- **模块一 #3** 燃气管理工作流系统（Spring Cloud + Nacos） → `platform_core/sync_outbox.py` 状态机与外盒核心 + [docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md](./docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md)
- **模块一 #4** 市政 GIS（Vue2 / ArcGIS / ECharts / GeoScene 麒麟封网） → [docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md](./docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md#2-燃气管理工作流与市政-gisgeoscene-server-麒麟封网离线核对清单)
- **模块二 #1** 全链路 SSO 与多源数据同步 → `platform_core/sso_auth.py`、`platform_core/sync_outbox.py`、`platform_core/gateway_mock.py`
- **模块二 #2** 现代全栈多端购物平台（React / Zustand / Vite / Node 20 / MongoDB） → [docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md](./docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md#31-web-端现代购物平台--知远-web-端)
- **模块二 #3** 知远（天文数据全平台终端：React / Flutter `go-router` / NASA APOD） → `GET /api/nasa/apod` 离线契约 Mock + [docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md](./docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md#32-flutter-移动端知远-android-端clean-architecture--go-router)
- **模块二 #4** 在线教育微服务重构（Spring Cloud Eureka / Redis / RocketMQ / MongoDB / Netty-SocketIO） → [docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md](./docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md#1-spring-cloud-微服务全景蓝图燃气工作流--在线教育对照)

---

## 3. 目录结构

```text
cloud-infra-sso-blueprint/
├── platform_core/
│   ├── __init__.py
│   ├── sso_auth.py          # HS256 JWT / PBKDF2-HMAC-SHA256 / Refresh 轮换与重放吊销 / RBAC
│   ├── sync_outbox.py       # SQLite 事务外盒 / 幂等键去重 / 指数退避重试 / 订单状态机
│   ├── gateway_mock.py      # http.server API 网关 Mock（Bearer JWT + RBAC + /api/nasa/apod）
│   └── cli.py               # `demo` 与 `serve` 命令行入口
├── infra/
│   ├── k8s/                 # Namespace / ConfigMap / Deployment / Service / Ingress / HPA
│   ├── helm/app-chart/      # Helm v2 Chart（Chart.yaml / values.yaml / templates/）
│   ├── jenkins/Jenkinsfile  # Build -> Test -> Harbor Push -> Helm Rollout -> Rollback
│   ├── pxc/                 # 3 节点 Percona XtraDB Cluster Compose 拓扑与备份速查
│   └── harbor/              # 内网离线 Harbor 部署、TLS、Robot Account 与 GC 指南
├── docs/
│   ├── INFRA_CICD_STEPS.md
│   ├── PXC_HA_GUIDE.md
│   └── SPRING_CLOUD_AND_GIS_BLUEPRINT.md
├── tests/
│   └── test_platform.py     # unittest + pytest 兼容（含 HTTP 冒烟与 YAML/Helm 校验）
├── .github/workflows/ci.yml
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## 4. 快速开始（零依赖运行）

### 4.1 环境要求
- 核心运行（`platform_core/`）：**Python >= 3.10，纯标准库，无需 `pip install` 任何依赖**。
- 运行测试中的 YAML 校验：需安装 `PyYAML`（`pip install pyyaml`）。

### 4.2 一键端到端演示（`demo`）

```bash
python -m platform_core.cli demo
```

已实测输出（Python 3.11.5）：

```text
=== [1/4] SSO Auth: PBKDF2 + HS256 JWT + Refresh Rotation + RBAC ===
  login ok: user=operator tenant=tenant-a roles=['dept_operator']
  tamper check: rejected invalid signature
  refresh rotation: replayed old token revoked session family
  family revocation: active sibling token invalidated
  rbac isolation: tenant-a operator denied access to tenant-b
=== [2/4] Transactional Outbox: Idempotency + State Machine + Backoff Retry ===
  idempotent create: order_id=ord_34452da4244ecacc replay_deduplicated=True
  state machine: PENDING -> PROCESSING -> COMPLETED; COMPLETED -> PENDING blocked
  duplicate webhook: deduplicated=True
  retry backoff=[2.0, 4.0, 8.0]s batches=[retried:1, retried:1, delivered:1] metrics={'applied_total': 4, 'pending': 0, 'processing': 0, 'delivered': 4, 'dead_letter': 0}
=== [3/4] Live HTTP Gateway Smoke Test ===
  http checks: no_token=401, external_orders=403, external_apod=200 (zhiyuan-apod-v1), operator_create=201, replay=200 (dedup=True)
=== [4/4] Demo Complete ===
  All pure-stdlib SSO, Outbox idempotency, backoff retry, and HTTP gateway checks PASSED.
```

### 4.3 启动本地 Mock API 网关（`serve`）

```bash
# 生产/联调请显式注入强随机 SSO_JWT_SECRET；未设置时仅生成进程级临时密钥
python -m platform_core.cli serve --host 127.0.0.1 --port 8080 --db ./data/platform.db
```

主要接口：

| 方法与路径 | 鉴权 / 权限 | 说明 |
| :--- | :--- | :--- |
| `GET /health` | 公开 | 健康检查与外盒队列指标 |
| `POST /auth/login` | 公开 | 校验 PBKDF2 密码哈希，签发 `access_token` + `refresh_token` |
| `POST /auth/refresh` | Refresh JWT | 严格轮换；旧令牌重放自动吊销整个会话家族 |
| `POST /auth/logout` | 可选 Bearer / Body | 写入吊销黑名单并撤销 Refresh 会话家族 |
| `GET /auth/me` | Bearer JWT | 查看当前主体、租户、部门与展开后的 RBAC 权限集 |
| `GET /api/orders` | `orders:read` | 按租户隔离列出订单（`platform_admin` 持 `tenant:cross` 可跨租户） |
| `POST /api/orders` | `orders:write` | 支持 `Idempotency-Key` 请求头；原子写订单与 Outbox 事件（201 / 重放 200） |
| `GET /api/orders/<id>` | `orders:read` | 查询订单详情及状态流转审计历史（跨租户返回 403） |
| `PATCH /api/orders/<id>/status` | `orders:transition` / `orders:cancel` | 状态机流转守卫 + 乐观锁 `expected_version`（非法跳转返回 409） |
| `GET /api/sync/events` | `sync:read` | 查询 Outbox 事件与同步指标 |
| `POST /api/sync/events` | `sync:write` | 多源 Webhook 幂等入队（重复投递不双写、不双应用） |
| `POST /api/sync/process` | `sync:process` | 批量消费待投递外盒事件（支持指数退避重试与死信队列） |
| `GET /api/nasa/apod` | `nasa:read` | `知远` 多端离线 APOD 契约 Mock（支持 `?date=` / `?count=1..5`） |

> 默认种子账号仅用于本地测试/演示，部署至任何共享环境请加上 `--no-seed-demo` 并通过外部 Secret 注入 `SSO_JWT_SECRET`。

---

## 5. 测试验证结果

```bash
python -m unittest discover -s tests -v
```

```text
Ran 13 tests in 2.273s

OK
```

覆盖范围：
1. 加盐 `PBKDF2-HMAC-SHA256` 随机性与常量时间校验（拒绝明文、伪造 MD5、残缺哈希；SQLite 中零明文落库）
2. HS256 JWT 签发/验签、Payload/签名篡改拒绝、`alg=none` 攻击拒绝、`exp`/`nbf`/`iss`/`typ` 校验
3. Refresh Token 轮换与重放攻击全家族吊销（含 SQLite 事务提交顺序回归保护）、登出黑名单、过期吊销清理
4. 多租户与跨部门 RBAC 权限矩阵校验
5. Transactional Outbox 幂等下单、重复 Webhook 绝不双应用（直投 & 入队双路径）、指数退避时间窗与 `DEAD_LETTER` 死信流转
6. 订单状态机流转守卫与乐观锁版本冲突拦截
7. 真实本地 `ThreadingHTTPServer` 端到端冒烟（401 未登录 / 403 越权与跨租户 / 200 & 201 正常授权 / 409 状态冲突 / `/auth/refresh` 轮换重放 / `/auth/logout` 吊销 / `/api/nasa/apod`）
8. `infra/k8s/*.yaml`、`infra/helm/app-chart/`（含 Go 模板平衡与冒烟渲染校验）、`infra/pxc/docker-compose.pxc.yml`、`.github/workflows/ci.yml` 及 `infra/jenkins/Jenkinsfile` 阶段完整性校验

---

## 6. 进阶参考文档

- [内网 CI/CD（GitLab + Jenkins + Harbor + K8s/Helm）分步手册](./docs/INFRA_CICD_STEPS.md)
- [3 节点 MySQL PXC / MSSQL 高可用部署与容灾演练指南](./docs/PXC_HA_GUIDE.md)
- [Spring Cloud 微服务、GeoScene 麒麟封网、React/Flutter 多端架构蓝图](./docs/SPRING_CLOUD_AND_GIS_BLUEPRINT.md)
- [Harbor 离线私有仓库安装指南](./infra/harbor/offline-install-guide.md)
- [PXC 运维与 XtraBackup 热备速查](./infra/pxc/README.md)
