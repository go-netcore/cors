# GO-NETCORE 跨域资源共享中间件

[![Go Reference](https://pkg.go.dev/badge/github.com/go-netcore/cors.svg)](https://pkg.go.dev/github.com/go-netcore/cors)
[![Go 1.21+](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&style=flat-square)](https://go.dev/dl/)
[![Apache-2.0 License](https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=flat-square)](LICENSE)
[![Latest Tag](https://img.shields.io/github/v/tag/go-netcore/cors.svg?style=flat-square)](https://github.com/go-netcore/cors/tags)

<div align="left">

中文 | [English](README_EN.md)

</div>

`cors` 为 GO-NETCORE HTTP 管线提供跨域资源共享中间件。它注册默认策略和命名策略，识别预检请求，校验请求来源、方法和请求头，并在允许时为普通请求或预检响应写入 CORS 头。

本模块只提供中间件，不创建 HTTP 服务器、主机或端点，也不是认证或授权机制。CORS 只约束浏览器对跨域响应的读取，不能阻止非浏览器客户端直接调用服务。

## 使用要求

- Go 1.21 或更高版本。
- `github.com/go-netcore/abs v1.0.4` 或兼容版本。
- `github.com/go-netcore/core v1.0.4` 或兼容版本。
- `github.com/go-netcore/ginject v1.0.3` 或兼容版本。
- `github.com/go-netcore/options v1.0.4` 或兼容版本。
- 快速开始示例还使用 `github.com/go-netcore/http v1.0.2` 构建管线。

## 安装

```bash
go get github.com/go-netcore/cors@latest
```

## 快速开始

下面的程序注册 CORS 服务和默认策略，然后构建包含 CORS 中间件的 HTTP 管线；它不会启动服务器：

```go
package main

import (
	"fmt"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/cors"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/ginject"
	netcorehttp "github.com/go-netcore/http"
)

func main() {
	services := core.New[*ginject.ServiceCollection]()
	ginject.AddSingleton[abshttp.IMiddlewareFactory, *abshttp.MiddlewareFactory](services)
	ginject.AddSingleton[logging.ILogger, *logging.Logger](services)

	cors.AddCors(func(options *cors.Options) {
		options.AddDefaultPolicy(func(builder *cors.PolicyBuilder) {
			builder.WithOrigins("https://app.example").
				WithMethods("GET").WithMethods("POST").
				WithHeaders("X-Token").
				WithExposedHeaders("X-Request-Id").
				WithPreflightMaxAge(time.Hour).
				AllowCredentials()
		})
	}, services)

	app := core.New[*netcorehttp.ApplicationBuilder](services.BuildServiceProvider(nil))
	cors.UseCors(app)

	fmt.Printf("cors pipeline ready: %T\n", app.Build())
}
```

`UseCors` 使用默认策略；`UseCorsByPolicy(name, app)` 为整段管线固定一个命名策略。路由端点若携带 `ICorsMetadata`，`Skip() == true` 会禁用该端点的 CORS；否则非空策略名覆盖静态选择，空策略名使用默认策略。端点没有 CORS 元数据时沿用中间件的静态选择。

预检阶段的目标端点是 `Access-Control-Request-Method` 指定的方法在当前路径上的端点，而不是当前 `OPTIONS` 请求匹配到的端点。因此 controller 返回的命名策略在浏览器预检中同样生效。中间件只读取目标端点元数据，不修改当前上下文已设置的端点。

## 策略模型

- `WithOrigins` 添加精确来源字符串；不接受空值、逗号或换行。
- `OriginAllowed` 使用自定义来源判定函数替代精确来源列表。
- `WithMethods`、`WithHeaders` 分别声明预检允许的请求方法和请求头。
- `WithExposedHeaders` 声明普通请求允许浏览器读取的响应头。
- `AllowAnyOrigin`、`AllowAnyMethod`、`AllowAnyHeader` 使用唯一 `*` 通配项。
- `WithPreflightMaxAge` 生成 `Access-Control-Max-Age` 的整数秒。
- `AllowCredentials`/`DisallowCredentials` 控制凭据支持。
- `AddPolicyByBuilder` 注册命名策略；`AddPolicy` 允许直接配置 `Policy`。
- 策略名和默认策略名必须非空；重复名称会 panic，不会静默覆盖。
- 默认策略名必须在添加任何策略前设置。

## 预检与普通请求

预检请求定义为带单个有效 `Origin`、带 `Access-Control-Request-Method` 的 OPTIONS 请求。中间件会校验请求方法和 `Access-Control-Request-Headers`；允许时写入 CORS 头并返回 204，拒绝时仍返回 204，但不写 CORS 权限头，由浏览器阻止实际请求。

预检请求找不到命名策略或默认策略，或端点通过 `Skip() == true` 显式禁用 CORS 时，直接返回 204 并写入必要的 `Vary`，不会进入后续管线；策略缺失时警告日志会输出最终解析到的策略名。普通请求找不到策略时仍继续后续管线，以保持 CORS 不承担服务端访问控制的边界。

普通请求在响应 `OnStarting` 阶段写入允许的 CORS 头。显式来源被拒绝时只保留 `Vary: Origin`，不写 `Access-Control-Allow-Origin`。无 `Origin` 的请求和非 CORS 请求继续后续管线。

预检响应会为 `Access-Control-Request-Method` 和 `Access-Control-Request-Headers` 增加 `Vary`。启用凭据并允许任意方法或请求头时，响应回显客户端请求的方法或头名，而不是发送与凭据不兼容的 `*`。

## 安全与缓存

- `AllowAnyOrigin` 与 `AllowCredentials` 的组合会被拒绝。
- `WithExposedHeaders("*")` 与 `AllowCredentials` 的组合会被拒绝。
- 多个、空值、逗号拼接或包含换行的 `Origin` 不会被视为允许来源。
- 显式来源策略写入 `Vary: Origin`；预检额外声明请求方法和请求头对应的 `Vary`。
- 预检无论被允许、被拒绝还是找不到策略，都由 CORS 中间件结束，不调用后续处理器。
- 策略应在服务开始接收流量前配置完成，之后视为只读。

## 并发与生命周期

`Options` 的策略表、默认名称和告警开关有并发保护；`ICorsService`、`ICorsPolicyProvider` 和中间件可并发处理请求。策略本身应在注册后停止修改。

使用端点元数据时，中间件要求上下文实现 `routing.IHttpContext`；其他上下文会记录警告并直接进入后续管线。普通请求若响应已经启动，CORS 头无法再添加，中间件会记录错误并继续。

## 当前限制

- 来源匹配只提供精确字符串或自定义函数，不内置子域名、端口范围或通配模式。
- 不提供策略动态重载或 `Access-Control-Allow-Private-Network`。
- 没有公开的端点元数据挂载辅助函数；当前由 MVC 等上层模块集成 `ICorsMetadata`。
- 预检拒绝和策略缺失均以“204 且无 CORS 权限头”表示，不使用独立错误状态。
- CORS 不替代认证、授权、CSRF 防护或服务端访问控制。

## 文档

- [API 参考](https://pkg.go.dev/github.com/go-netcore/cors)
- [指南](https://doc.go-netcore.net/cn/cors)
- [源码仓库](https://github.com/go-netcore/cors)

## 许可证

本项目使用 [Apache License 2.0](LICENSE)。
