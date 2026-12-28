import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

type Language = 'go' | 'python' | 'java' | 'javascript'
type Kind = 'source' | 'sink' | 'sanitizer'
type Rule = {
  fsig?: string
  path?: string
  calleeType?: string
  scopeFile?: string
  scopeFunc?: string
  args?: string[]
  argNum?: number
  attribute?: string
  sanitizerIds?: string[]
  id?: string
  sanitizerType?: string
  sanitizerScenario?: string
}
type Pack = {
  checkerIds: string[]
  sources: Record<string, Rule[]>
  sinks: Record<string, Rule[]>
  sanitizers: Rule[] | Record<string, Rule[]>
  entrypoints?: { filePath: string; functionName: string; packageName?: string }[]
}
type SinkCase = { name: string; call: (v: string) => string }
type SanitizerCase = { id: string; expression: (v: string) => string; sink: string; wrongSink: string }
type Case = { name: string; body: string; sink?: string; sanitizer?: string; clean?: boolean }
type PhysicalLocation = { artifactLocation: { uri: string }; region: { startLine: number; snippet?: { text: string } } }
type Finding = {
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags?: string
  locations: { physicalLocation: PhysicalLocation }[]
  codeFlows: { threadFlows: { locations: { location: { physicalLocation: PhysicalLocation } }[] }[] }[]
}

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr55-validation-artifacts')
const settings = {
  go: { slug: 'go', checker: 'taint_flow_go_input', analyzer: 'GoAnalyzer', extension: 'go' },
  python: { slug: 'python', checker: 'taint_flow_python_input', analyzer: 'PythonAnalyzer', extension: 'py' },
  java: { slug: 'java', checker: 'taint_flow_java_input', analyzer: 'JavaAnalyzer', extension: 'java' },
  javascript: { slug: 'js', checker: 'taint_flow_js_input', analyzer: 'JavaScriptAnalyzer', extension: 'js' },
} as const
const languages = Object.keys(settings) as Language[]

// Complete portable projections, including the baseline (not just extensions).
// Each historical reference is reconstructed from the baseline plus its own
// additions. Available live references always supplement this snapshot.
const baselineSnapshot: string[] = [
  'callee:*:exec',
  'callee:*:getAllGetAndPost',
  'callee:*:getAllRequest',
  'callee:*:getCookie',
  'callee:*:getEnv',
  'callee:*:getHeader',
  'callee:*:getPost',
  'callee:*:getQuery',
  'callee:*:getRequest',
  'callee:*:getUnSafeData',
  'callee:*:input',
  'callee:*:multi_query',
  'callee:*:param',
  'callee:*:prepare',
  'callee:*:query',
  'callee:*:queryColumn',
  'callee:*:queryValue',
  'callee:*Collection:Aggregate',
  'callee:*Collection:CountDocuments',
  'callee:*Collection:DeleteMany',
  'callee:*Collection:DeleteOne',
  'callee:*Collection:Distinct',
  'callee:*Collection:Find',
  'callee:*Collection:FindOne',
  'callee:*Collection:FindOneAndDelete',
  'callee:*Collection:FindOneAndReplace',
  'callee:*Collection:FindOneAndUpdate',
  'callee:*Collection:ReplaceOne',
  'callee:*Collection:UpdateMany',
  'callee:*Collection:UpdateOne',
  'callee:*Collection:Watch',
  'callee:*DB:Get',
  'callee:*DB:MustExec',
  'callee:*DB:NamedExec',
  'callee:*DB:NamedQuery',
  'callee:*DB:Queryx',
  'callee:*DB:Select',
  'callee:*Engine:Alias',
  'callee:*Engine:And',
  'callee:*Engine:Exec',
  'callee:*Engine:GroupBy',
  'callee:*Engine:Having',
  'callee:*Engine:In',
  'callee:*Engine:Join',
  'callee:*Engine:NamedQuery',
  'callee:*Engine:NotIn',
  'callee:*Engine:Or',
  'callee:*Engine:OrderBy',
  'callee:*Engine:Query',
  'callee:*Engine:QueryInterface',
  'callee:*Engine:QueryString',
  'callee:*Engine:SQL',
  'callee:*Engine:Select',
  'callee:*Engine:SetExpr',
  'callee:*Engine:Sum',
  'callee:*Engine:SumInt',
  'callee:*Engine:Sums',
  'callee:*Engine:SumsInt',
  'callee:*Engine:Where',
  'callee:*Session:Alias',
  'callee:*Session:And',
  'callee:*Session:Exec',
  'callee:*Session:GroupBy',
  'callee:*Session:Having',
  'callee:*Session:In',
  'callee:*Session:Join',
  'callee:*Session:NamedQuery',
  'callee:*Session:NotIn',
  'callee:*Session:Or',
  'callee:*Session:OrderBy',
  'callee:*Session:Query',
  'callee:*Session:QueryInterface',
  'callee:*Session:QueryString',
  'callee:*Session:SQL',
  'callee:*Session:Select',
  'callee:*Session:SetExpr',
  'callee:*Session:Sum',
  'callee:*Session:SumInt',
  'callee:*Session:Sums',
  'callee:*Session:SumsInt',
  'callee:*Session:Where',
  'callee:*flag.FlagSet:GetString',
  'callee:*gin.Context:Bind',
  'callee:*gin.Context:BindHeader',
  'callee:*gin.Context:BindJSON',
  'callee:*gin.Context:BindQuery',
  'callee:*gin.Context:BindUri',
  'callee:*gin.Context:BindWith',
  'callee:*gin.Context:BindXML',
  'callee:*gin.Context:BindYAML',
  'callee:*gin.Context:ClientIP',
  'callee:*gin.Context:ContentType',
  'callee:*gin.Context:Cookie',
  'callee:*gin.Context:DefaultPostForm',
  'callee:*gin.Context:DefaultQuery',
  'callee:*gin.Context:FormFile',
  'callee:*gin.Context:FullPath',
  'callee:*gin.Context:GetHeader',
  'callee:*gin.Context:GetPostForm',
  'callee:*gin.Context:GetPostFormArray',
  'callee:*gin.Context:GetPostFormMap',
  'callee:*gin.Context:GetQuery',
  'callee:*gin.Context:GetQueryArray',
  'callee:*gin.Context:GetQueryMap',
  'callee:*gin.Context:GetRawData',
  'callee:*gin.Context:GetString',
  'callee:*gin.Context:GetStringMap',
  'callee:*gin.Context:GetStringMapString',
  'callee:*gin.Context:GetStringMapStringSlice',
  'callee:*gin.Context:GetStringSlice',
  'callee:*gin.Context:MustBindWith',
  'callee:*gin.Context:Param',
  'callee:*gin.Context:PostForm',
  'callee:*gin.Context:PostFormArray',
  'callee:*gin.Context:PostFormMap',
  'callee:*gin.Context:Query',
  'callee:*gin.Context:QueryArray',
  'callee:*gin.Context:QueryMap',
  'callee:*gin.Context:SaveUploadedFile',
  'callee:*gin.Context:ShouldBind',
  'callee:*gin.Context:ShouldBindBodyWith',
  'callee:*gin.Context:ShouldBindHeader',
  'callee:*gin.Context:ShouldBindJSON',
  'callee:*gin.Context:ShouldBindQuery',
  'callee:*gin.Context:ShouldBindUri',
  'callee:*gin.Context:ShouldBindWith',
  'callee:*gin.Context:ShouldBindXML',
  'callee:*gin.Context:ShouldBindYAML',
  'callee:*gorm.DB:Create',
  'callee:*gorm.DB:Distinct',
  'callee:*gorm.DB:Exec',
  'callee:*gorm.DB:Find',
  'callee:*gorm.DB:FindInBatches',
  'callee:*gorm.DB:First',
  'callee:*gorm.DB:Group',
  'callee:*gorm.DB:Having',
  'callee:*gorm.DB:Joins',
  'callee:*gorm.DB:Last',
  'callee:*gorm.DB:Not',
  'callee:*gorm.DB:Or',
  'callee:*gorm.DB:Order',
  'callee:*gorm.DB:Pluck',
  'callee:*gorm.DB:Raw',
  'callee:*gorm.DB:Save',
  'callee:*gorm.DB:Scan',
  'callee:*gorm.DB:Select',
  'callee:*gorm.DB:Statement.AddClause',
  'callee:*gorm.DB:Statement.AddClauseIfNotExists',
  'callee:*gorm.DB:Table',
  'callee:*gorm.DB:Take',
  'callee:*gorm.DB:Update',
  'callee:*gorm.DB:UpdateColumn',
  'callee:*gorm.DB:Updates',
  'callee:*gorm.DB:Where',
  'callee:*http.Request:Cookies',
  'callee:*http.Request:FormValue',
  'callee:*http.Request:GetBody',
  'callee:*http.Request:MultipartReader',
  'callee:*http.Request:ParseMultipartForm',
  'callee:*http.Request:PostFormValue',
  'callee:*http.Request:Query',
  'callee:*http.Request:Referer',
  'callee:*http.Request:UserAgent',
  'callee:*mongo.Collection:Find',
  'callee:*mongo.Collection:FindOne',
  'callee:*pflag.FlagSet:GetString',
  'callee:*pg.Conn:Exec',
  'callee:*pg.Conn:ExecContext',
  'callee:*pg.Conn:ExecOne',
  'callee:*pg.Conn:ExecOneContext',
  'callee:*pg.Conn:FormatQuery',
  'callee:*pg.Conn:Prepare',
  'callee:*pg.Conn:Query',
  'callee:*pg.Conn:QueryContext',
  'callee:*pg.Conn:QueryOne',
  'callee:*pg.Conn:QueryOneContext',
  'callee:*pg.DB:Exec',
  'callee:*pg.DB:ExecContext',
  'callee:*pg.DB:ExecOne',
  'callee:*pg.DB:ExecOneContext',
  'callee:*pg.DB:FormatQuery',
  'callee:*pg.DB:Prepare',
  'callee:*pg.DB:Query',
  'callee:*pg.DB:QueryContext',
  'callee:*pg.DB:QueryOne',
  'callee:*pg.DB:QueryOneContext',
  'callee:*pg.Query:ColumnExpr',
  'callee:*pg.Query:For',
  'callee:*pg.Query:FormatQuery',
  'callee:*pg.Query:GroupExpr',
  'callee:*pg.Query:Having',
  'callee:*pg.Query:Join',
  'callee:*pg.Query:OrderExpr',
  'callee:*pg.Query:TableExpr',
  'callee:*pg.Query:Where',
  'callee:*pg.Query:WhereIn',
  'callee:*pg.Query:WhereInMulti',
  'callee:*pg.Query:WhereOr',
  'callee:*pg.Tx:FormatQuery',
  'callee:*pg.Tx:Prepare',
  'callee:*redis.Client:Get',
  'callee:*redis.Client:Set',
  'callee:*redis.Client:XAdd',
  'callee:*redis.Client:XRead',
  'callee:*sql.DB:Begin.Exec',
  'callee:*sql.DB:Begin.ExecContext',
  'callee:*sql.DB:Begin.Query',
  'callee:*sql.DB:BeginTx.Exec',
  'callee:*sql.DB:BeginTx.ExecContext',
  'callee:*sql.DB:BeginTx.Query',
  'callee:*sql.DB:ColumnExpr',
  'callee:*sql.DB:DistinctOn',
  'callee:*sql.DB:Exec',
  'callee:*sql.DB:ExecContext',
  'callee:*sql.DB:For',
  'callee:*sql.DB:GroupExpr',
  'callee:*sql.DB:Having',
  'callee:*sql.DB:ModelTableExpr',
  'callee:*sql.DB:NewRaw',
  'callee:*sql.DB:OrderExpr',
  'callee:*sql.DB:Prepare',
  'callee:*sql.DB:PrepareContext',
  'callee:*sql.DB:Query',
  'callee:*sql.DB:QueryContext',
  'callee:*sql.DB:QueryRow',
  'callee:*sql.DB:QueryRowContext',
  'callee:*sql.DB:Raw',
  'callee:*sql.DB:TableExpr',
  'callee:*sql.DB:Where',
  'callee:*sql.DB:WhereOr',
  'callee:*sqlx.DB:Exec',
  'callee:*sqlx.DB:Get',
  'callee:*sqlx.DB:QueryRowx',
  'callee:*sqlx.DB:Select',
  'callee:*tar.Reader:Next',
  'callee:*xorm.Session:Sql',
  'callee:*zip.File:Open',
  'callee:AlipaySqlEscapeUtil:escapeSql',
  'callee:DOMDocument:load',
  'callee:DOMDocument:loadXML',
  'callee:DbExecuter:execute',
  'callee:GroovyClassLoader:parseClass',
  'callee:GroovySandboxExpressionChecker:getSecureASTCustomizer',
  'callee:PDO:exec',
  'callee:PDO:prepare',
  'callee:PDO:query',
  'callee:PDO:quote',
  'callee:Runtime.getRuntime():exec',
  'callee:Runtime:exec',
  'callee:SimpleXMLElement:load',
  'callee:SimpleXMLElement:loadXML',
  'callee:SimpleXMLIterator:load',
  'callee:Statement:executeQuery',
  'callee:XMLReader:open',
  'callee:cn.hutool.http.HttpRequest:post',
  'callee:com.alipay.common.security.util.secutils.cmd.AlipayCmdChecker:hookStart',
  'callee:com.alipay.common.security.util.secutils.cmd.CmdParameterChecker:checkCmdParameter',
  'callee:com.squareup.okhttp.Call:execute',
  'callee:encoding/gob:Decode',
  'callee:encoding/json:Unmarshal',
  'callee:encoding/xml:Unmarshal',
  'callee:fmt:Fprintf',
  'callee:gdb.Core:DoCommit',
  'callee:gdb.Core:DoExec',
  'callee:gdb.Core:DoPrepare',
  'callee:gdb.Core:DoQuery',
  'callee:gdb.Core:GetScan',
  'callee:gdb.Core:GetStruct',
  'callee:gdb.Core:GetStructs',
  'callee:gdb.DB:DoCommit',
  'callee:gdb.DB:DoExec',
  'callee:gdb.DB:DoPrepare',
  'callee:gdb.DB:DoQuery',
  'callee:gdb.DB:Exec',
  'callee:gdb.DB:GetAll',
  'callee:gdb.DB:GetArray',
  'callee:gdb.DB:GetCount',
  'callee:gdb.DB:GetOne',
  'callee:gdb.DB:GetScan',
  'callee:gdb.DB:GetStruct',
  'callee:gdb.DB:GetStructs',
  'callee:gdb.DB:GetValue',
  'callee:gdb.DB:Prepare',
  'callee:gdb.DB:Query',
  'callee:gdb.DB:Raw',
  'callee:gdb.TX:DoCommit',
  'callee:gdb.TX:DoExec',
  'callee:gdb.TX:DoPrepare',
  'callee:gdb.TX:DoQuery',
  'callee:gdb.TX:GetScan',
  'callee:gdb.TX:GetStruct',
  'callee:gdb.TX:GetStructs',
  'callee:github.com/gin-gonic/gin.Context:AsciiJSON',
  'callee:github.com/gin-gonic/gin.Context:Data',
  'callee:github.com/gin-gonic/gin.Context:File',
  'callee:github.com/gin-gonic/gin.Context:FileAttachment',
  'callee:github.com/gin-gonic/gin.Context:FileFromFS',
  'callee:github.com/gin-gonic/gin.Context:HTML',
  'callee:github.com/gin-gonic/gin.Context:JSON',
  'callee:github.com/gin-gonic/gin.Context:JSONP',
  'callee:github.com/gin-gonic/gin.Context:PureJSON',
  'callee:github.com/gin-gonic/gin.Context:String',
  'callee:github.com/gin-gonic/gin.Context:XML',
  'callee:github.com/gin-gonic/gin.Context:YAML',
  'callee:github.com/gorilla/mux:Vars',
  'callee:github.com/labstack/echo.Context:HTML',
  'callee:github.com/labstack/echo.Context:JSON',
  'callee:github.com/labstack/echo.Context:Render',
  'callee:github.com/rs/zerolog:Msgf',
  'callee:github.com/rs/zerolog:Printf',
  'callee:github.com/sirupsen/logrus:Infof',
  'callee:github.com/spf13/viper:GetString',
  'callee:go.uber.org/zap:S().Infof',
  'callee:google.golang.org/grpc/metadata:FromIncomingContext',
  'callee:google.golang.org/grpc/metadata:NewOutgoingContext',
  'callee:google.golang.org/grpc:SendHeader',
  'callee:google.golang.org/grpc:SetHeader',
  'callee:google.golang.org/protobuf/proto:Unmarshal',
  'callee:gopkg.in/yaml.v2:Unmarshal',
  'callee:gopkg.in/yaml.v3:Unmarshal',
  'callee:grpc.ServerStream:RecvMsg',
  'callee:html/template:Execute',
  'callee:http.Header:Get',
  'callee:http.Header:Values',
  'callee:http:ParseCookie',
  'callee:http:ServeFile',
  'callee:io/ioutil:ReadFile',
  'callee:io:WriteString',
  'callee:ioutil:ReadAll',
  'callee:java.net.HttpURLConnection:openConnection',
  'callee:java.net.URL:openConnection',
  'callee:java.sql.Statement:executeQuery',
  'callee:javax.script.ScriptEngine:eval',
  'callee:log:Printf',
  'callee:mysqli:multi_query',
  'callee:mysqli:prepare',
  'callee:mysqli:query',
  'callee:mysqli:real_escape_string',
  'callee:net/http.ResponseWriter:Write',
  'callee:net/http:Error',
  'callee:org.apache.http.impl.client.CloseableHttpClient:execute',
  'callee:org.yaml.snakeyaml.Yaml:loadAll',
  'callee:org.yaml.snakeyaml.constructor.SafeConstructor:SafeConstructor',
  'callee:os/exec:Command',
  'callee:os/exec:CommandContext',
  'callee:os:Create',
  'callee:os:Getenv',
  'callee:os:OpenFile',
  'callee:os:ReadFile',
  'callee:os:Remove',
  'callee:os:RemoveAll',
  'callee:os:Rename',
  'callee:syscall:Exec',
  'callee:syscall:StartProcess',
  'callee:text/template:Execute',
  'sanitizer:SafeConstructor',
  'sanitizer:addslashes',
  'sanitizer:basename',
  'sanitizer:checkCmdParameter',
  'sanitizer:ctype_alnum',
  'sanitizer:ctype_alpha',
  'sanitizer:ctype_digit',
  'sanitizer:dirname',
  'sanitizer:escapeSql',
  'sanitizer:escapeshellarg',
  'sanitizer:escapeshellcmd',
  'sanitizer:filter_input',
  'sanitizer:filter_var',
  'sanitizer:floatval',
  'sanitizer:getSecureASTCustomizer',
  'sanitizer:hookStart',
  'sanitizer:htmlentities',
  'sanitizer:htmlspecialchars',
  'sanitizer:intval',
  'sanitizer:is_numeric',
  'sanitizer:libxml_disable_entity_loader',
  'sanitizer:mysqli_real_escape_string',
  'sanitizer:pg_escape_literal',
  'sanitizer:pg_escape_string',
  'sanitizer:preg_replace',
  'sanitizer:quote',
  'sanitizer:rawurlencode',
  'sanitizer:real_escape_string',
  'sanitizer:realpath',
  'sanitizer:strip_tags',
  'sanitizer:urlencode',
  'sink:@alipay/egg-slark.default.generate',
  'sink:@alipay/egg-slark.generate',
  'sink:Aggregate',
  'sink:Alias',
  'sink:And',
  'sink:AsciiJSON',
  'sink:Begin.Exec',
  'sink:Begin.ExecContext',
  'sink:Begin.Query',
  'sink:BeginTx.Exec',
  'sink:BeginTx.ExecContext',
  'sink:BeginTx.Query',
  'sink:Chromium',
  'sink:ColumnExpr',
  'sink:Command',
  'sink:CommandContext',
  'sink:CountDocuments',
  'sink:Create',
  'sink:Data',
  'sink:Decode',
  'sink:DeleteMany',
  'sink:DeleteOne',
  'sink:Distinct',
  'sink:DistinctOn',
  'sink:DoCommit',
  'sink:DoExec',
  'sink:DoPrepare',
  'sink:DoQuery',
  'sink:Error',
  'sink:Exec',
  'sink:ExecContext',
  'sink:ExecOne',
  'sink:ExecOneContext',
  'sink:Execute',
  'sink:File',
  'sink:FileAttachment',
  'sink:FileFromFS',
  'sink:Find',
  'sink:FindInBatches',
  'sink:FindOne',
  'sink:FindOneAndDelete',
  'sink:FindOneAndReplace',
  'sink:FindOneAndUpdate',
  'sink:First',
  'sink:Flask.send_from_directory',
  'sink:For',
  'sink:FormatQuery',
  'sink:Fprintf',
  'sink:Get',
  'sink:GetAll',
  'sink:GetArray',
  'sink:GetCount',
  'sink:GetOne',
  'sink:GetScan',
  'sink:GetStruct',
  'sink:GetStructs',
  'sink:GetValue',
  'sink:Group',
  'sink:GroupBy',
  'sink:GroupExpr',
  'sink:HTML',
  'sink:Having',
  'sink:In',
  'sink:Infof',
  'sink:JSON',
  'sink:JSON.stringify',
  'sink:JSONP',
  'sink:Join',
  'sink:Joins',
  'sink:Last',
  'sink:Model.where',
  'sink:ModelTableExpr',
  'sink:Msgf',
  'sink:MustExec',
  'sink:MyModel.objects.raw',
  'sink:MyModel.raw',
  'sink:NamedExec',
  'sink:NamedQuery',
  'sink:NewRaw',
  'sink:Not',
  'sink:NotIn',
  'sink:OpenFile',
  'sink:Or',
  'sink:Order',
  'sink:OrderBy',
  'sink:OrderExpr',
  'sink:Pluck',
  'sink:Prepare',
  'sink:PrepareContext',
  'sink:Printf',
  'sink:PureJSON',
  'sink:Query',
  'sink:QueryContext',
  'sink:QueryInterface',
  'sink:QueryOne',
  'sink:QueryOneContext',
  'sink:QueryRow',
  'sink:QueryRowContext',
  'sink:QueryString',
  'sink:Queryx',
  'sink:Raw',
  'sink:Remove',
  'sink:RemoveAll',
  'sink:Rename',
  'sink:Render',
  'sink:ReplaceOne',
  'sink:Runtime.getRuntime().exec',
  'sink:S().Infof',
  'sink:SQL',
  'sink:Select',
  'sink:SendHeader',
  'sink:ServeFile',
  'sink:SetExpr',
  'sink:SetHeader',
  'sink:SinkUtil.sink',
  'sink:Sql',
  'sink:StartProcess',
  'sink:Statement.AddClause',
  'sink:Statement.AddClauseIfNotExists',
  'sink:String',
  'sink:Sum',
  'sink:SumInt',
  'sink:Sums',
  'sink:SumsInt',
  'sink:Table',
  'sink:TableExpr',
  'sink:Take',
  'sink:Template.render',
  'sink:Unmarshal',
  'sink:UpdateMany',
  'sink:UpdateOne',
  'sink:User.query().whereRaw',
  'sink:Watch',
  'sink:Where',
  'sink:WhereIn',
  'sink:WhereInMulti',
  'sink:WhereOr',
  'sink:Write',
  'sink:WriteString',
  'sink:XML',
  'sink:YAML',
  'sink:YAML.stringify',
  'sink:[innerHTML]',
  'sink:__taint_sink',
  'sink:aiofiles.open',
  'sink:app.curl',
  'sink:assert',
  'sink:asyncio.create_subprocess_shell',
  'sink:axios',
  'sink:axios.get',
  'sink:axios.post',
  'sink:call_user_func',
  'sink:call_user_func_array',
  'sink:child_process.exec',
  'sink:child_process.execSync',
  'sink:child_process.spawn',
  'sink:child_process.spawnSync',
  'sink:chmod',
  'sink:chown',
  'sink:conn.Query',
  'sink:conn.QueryOne',
  'sink:conn.Queue',
  'sink:conn.QueueOne',
  'sink:conn.Write',
  'sink:conn.WriteOne',
  'sink:conn.query',
  'sink:connection.query',
  'sink:console.error',
  'sink:console.log',
  'sink:copy',
  'sink:create_function',
  'sink:ctx.app.mysql.query',
  'sink:ctx.curl',
  'sink:ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord',
  'sink:ctx.oneapi.chairmosn.EchoFacade.echo',
  'sink:ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay',
  'sink:ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override',
  'sink:ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override',
  'sink:ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override',
  'sink:curl_init',
  'sink:curl_setopt',
  'sink:cursor.execute',
  'sink:dangerouslySetInnerHTML',
  'sink:db.execute_sql',
  'sink:django.http.HttpResponse',
  'sink:django.settings.SECRET_KEY',
  'sink:django.shortcuts.render',
  'sink:dom-iterator.next',
  'sink:echo',
  'sink:ejs.render',
  'sink:engine.execute',
  'sink:error_log',
  'sink:eval',
  'sink:exec',
  'sink:exec.Command',
  'sink:exec.CommandContext',
  'sink:exec.LookPath',
  'sink:execSync',
  'sink:execute',
  'sink:executeQuery',
  'sink:express.static',
  'sink:fastapi.Response',
  'sink:fastapi.responses.HTMLResponse',
  'sink:fetch',
  'sink:file_get_contents',
  'sink:file_put_contents',
  'sink:flask.Response',
  'sink:flask.render_template',
  'sink:fopen',
  'sink:fputcsv',
  'sink:fs.createReadStream',
  'sink:fs.readFileSync',
  'sink:fs.writeFileSync',
  'sink:fsockopen',
  'sink:fwrite',
  'sink:handlebars.compile',
  'sink:header',
  'sink:header_remove',
  'sink:http.Get',
  'sink:http.NewRequest',
  'sink:http.Post',
  'sink:http.client.HTTPConnection.request',
  'sink:http.request',
  'sink:http_response_code',
  'sink:httpx.AsyncClient.get',
  'sink:include',
  'sink:include_once',
  'sink:json.xxdumps',
  'sink:ldap_list',
  'sink:ldap_read',
  'sink:ldap_search',
  'sink:load',
  'sink:loadAll',
  'sink:loadXML',
  'sink:logging.Logger.error',
  'sink:logging.Logger.info',
  'sink:logging.exception',
  'sink:mkdir',
  'sink:move_uploaded_file',
  'sink:msgpack.encode',
  'sink:multi_query',
  'sink:mysql2.createConnection.query',
  'sink:mysql_query',
  'sink:mysqli_multi_query',
  'sink:mysqli_prepare',
  'sink:mysqli_query',
  'sink:node-fetch',
  'sink:node-serialize.unserialize',
  'sink:node:vm.runInContext',
  'sink:node:vm.runInNewContext',
  'sink:node:vm.runInThisContext',
  'sink:node:vm2.VM.run',
  'sink:nunjucks.renderString',
  'sink:open',
  'sink:openConnection',
  'sink:os.execl',
  'sink:os.execle',
  'sink:os.execlp',
  'sink:os.execlpe',
  'sink:os.execv',
  'sink:os.execve',
  'sink:os.execvp',
  'sink:os.execvpe',
  'sink:os.popen',
  'sink:os.remove',
  'sink:os.rename',
  'sink:os.system',
  'sink:parseClass',
  'sink:passthru',
  'sink:pathlib.Path.write_text',
  'sink:pcntl_exec',
  'sink:pg_query',
  'sink:pg_query_params',
  'sink:pickle.dump',
  'sink:pickle.dumps',
  'sink:pickle.loads',
  'sink:pino.info',
  'sink:popen',
  'sink:post',
  'sink:preg_replace',
  'sink:prepare',
  'sink:print',
  'sink:printf',
  'sink:prisma.$queryRawUnsafe',
  'sink:proc_open',
  'sink:proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:pug.renderFile',
  'sink:query',
  'sink:queryColumn',
  'sink:queryValue',
  'sink:readfile',
  'sink:rename',
  'sink:request',
  'sink:request.urlopen',
  'sink:requests.get',
  'sink:requests.post',
  'sink:require',
  'sink:require_once',
  'sink:res.end',
  'sink:res.json',
  'sink:res.send',
  'sink:res.sendFile',
  'sink:res.status().send',
  'sink:rimraf',
  'sink:rmdir',
  'sink:rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:sequelize.query',
  'sink:session.execute',
  'sink:setcookie',
  'sink:setrawcookie',
  'sink:shell_exec',
  'sink:shelljs.exec',
  'sink:shutil.move',
  'sink:simplexml_load_file',
  'sink:simplexml_load_string',
  'sink:smtplib.SMTP.sendmail',
  'sink:spawnSync',
  'sink:squirrel.Delete',
  'sink:squirrel.Expr',
  'sink:squirrel.Insert',
  'sink:squirrel.Select',
  'sink:squirrel.Update',
  'sink:ssh2-sftp-client.get',
  'sink:ssh2-sftp-client.put',
  'sink:structlog.get_logger().msg',
  'sink:subprocess.Popen',
  'sink:subprocess.call',
  'sink:subprocess.run',
  'sink:syslog',
  'sink:system',
  'sink:tempnam',
  'sink:this.app.curl',
  'sink:this.app.mysql.query',
  'sink:this.ctx.app.mysql.query',
  'sink:this.ctx.curl',
  'sink:this.ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord',
  'sink:this.ctx.oneapi.chairmosn.EchoFacade.echo',
  'sink:this.ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay',
  'sink:this.ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:this.ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:this.ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override',
  'sink:this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override',
  'sink:this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override',
  'sink:this.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord',
  'sink:this.oneapi.chairmosn.EchoFacade.echo',
  'sink:this.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay',
  'sink:this.proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:this.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:this.proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:this.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'sink:this.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'sink:this.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'sink:tmpfile',
  'sink:traceback.print_exc',
  'sink:unlink',
  'sink:unserialize',
  'sink:urllib.request.urlopen',
  'sink:v-html',
  'sink:vm.runInContext',
  'sink:vm.runInNewContext',
  'sink:vm.runInThisContext',
  'sink:vm2.VM.run',
  'sink:vprintf',
  'sink:winston.info',
  'sink:yaml.dump',
  'sink:yaml.load',
  'source:Accepted',
  'source:ActivatedRoute.params',
  'source:ActivatedRoute.queryParams',
  'source:ActivatedRoute.snapshot.data',
  'source:Args',
  'source:Bind',
  'source:BindHeader',
  'source:BindJSON',
  'source:BindQuery',
  'source:BindUri',
  'source:BindWith',
  'source:BindXML',
  'source:BindYAML',
  'source:Body',
  'source:COOKIES',
  'source:ClientIP',
  'source:ContentType',
  'source:Cookie',
  'source:Cookies',
  'source:Create',
  'source:DefaultPostForm',
  'source:DefaultQuery',
  'source:Exec',
  'source:FILES',
  'source:Find',
  'source:Form',
  'source:FormFile',
  'source:FormValue',
  'source:FromIncomingContext',
  'source:FullPath',
  'source:GET',
  'source:Get',
  'source:GetBody',
  'source:GetHeader',
  'source:GetPostForm',
  'source:GetPostFormArray',
  'source:GetPostFormMap',
  'source:GetQuery',
  'source:GetQueryArray',
  'source:GetQueryMap',
  'source:GetRawData',
  'source:GetString',
  'source:GetStringMap',
  'source:GetStringMapString',
  'source:GetStringMapStringSlice',
  'source:GetStringSlice',
  'source:Getenv',
  'source:Headers',
  'source:JSON.parse',
  'source:Joins',
  'source:Key',
  'source:MultipartForm',
  'source:MultipartReader',
  'source:MustBindWith',
  'source:NewOutgoingContext',
  'source:Next',
  'source:Open',
  'source:POST',
  'source:Param',
  'source:Params',
  'source:ParseCookie',
  'source:ParseMultipartForm',
  'source:PostForm',
  'source:PostFormArray',
  'source:PostFormMap',
  'source:PostFormValue',
  'source:Query',
  'source:QueryArray',
  'source:QueryMap',
  'source:QueryRowx',
  'source:Raw',
  'source:ReadAll',
  'source:ReadFile',
  'source:RecvMsg',
  'source:Referer',
  'source:Request',
  'source:RoutingKey',
  'source:Save',
  'source:SaveUploadedFile',
  'source:Scan',
  'source:Select',
  'source:Set',
  'source:ShouldBind',
  'source:ShouldBindBodyWith',
  'source:ShouldBindHeader',
  'source:ShouldBindJSON',
  'source:ShouldBindQuery',
  'source:ShouldBindUri',
  'source:ShouldBindWith',
  'source:ShouldBindXML',
  'source:ShouldBindYAML',
  'source:URL.Path',
  'source:URL.Query',
  'source:URL.RawPath',
  'source:URL.RawQuery',
  'source:Unmarshal',
  'source:Update',
  'source:UpdateColumn',
  'source:Updates',
  'source:UserAgent',
  'source:Value',
  'source:Values',
  'source:Vars',
  'source:WebSocket.url',
  'source:Where',
  'source:XAdd',
  'source:XRead',
  'source:YAML.load',
  'source:YAML.parse',
  'source:_COOKIE',
  'source:_FILES',
  'source:_GET',
  'source:_POST',
  'source:_REQUEST',
  'source:_SERVER',
  'source:__taint_src',
  'source:aa',
  'source:advisorId',
  'source:args',
  'source:argv',
  'source:body',
  'source:call',
  'source:call.metadata.getMap',
  'source:call.request',
  'source:context.params',
  'source:context.query',
  'source:context.req',
  'source:cookie',
  'source:cookies',
  'source:ctx.get',
  'source:ctx.headers',
  'source:ctx.ip',
  'source:ctx.ips',
  'source:ctx.params',
  'source:ctx.queries',
  'source:ctx.query',
  'source:ctx.req.files',
  'source:ctx.request',
  'source:ctx.request.body',
  'source:ctx.user.userId',
  'source:ctx.userId',
  'source:data',
  'source:debug_port',
  'source:decode_message',
  'source:document.cookie',
  'source:dotenv_values',
  'source:environ',
  'source:execute',
  'source:fetch.body',
  'source:fetch.headers',
  'source:fetch.url',
  'source:file',
  'source:filename',
  'source:files',
  'source:flask.request',
  'source:form',
  'source:fuzzyStr',
  'source:get',
  'source:getAllGetAndPost',
  'source:getAllRequest',
  'source:getCookie',
  'source:getEnv',
  'source:getHeader',
  'source:getPost',
  'source:getQuery',
  'source:getRequest',
  'source:getUnSafeData',
  'source:get_argument',
  'source:get_arguments',
  'source:get_json',
  'source:getenv',
  'source:handle_request',
  'source:headers',
  'source:history.state',
  'source:ini.parse',
  'source:input',
  'source:insecure_channel',
  'source:instId',
  'source:invocation_metadata',
  'source:ioredis.get',
  'source:json',
  'source:kwargs',
  'source:load',
  'source:loads',
  'source:localStorage',
  'source:location.hash',
  'source:location.pathname',
  'source:location.search',
  'source:message.key.toString',
  'source:message.value.toString',
  'source:msg.content.toString',
  'source:msg.fields.routingKey',
  'source:msgpack.decode',
  'source:on_event',
  'source:on_message',
  'source:options.headers',
  'source:options.path',
  'source:param',
  'source:params',
  'source:parse_args',
  'source:parse_qs',
  'source:parts',
  'source:path',
  'source:path_params',
  'source:payload.toString',
  'source:postMessage.data',
  'source:process.argv',
  'source:process.env',
  'source:protobufjs.Message.decode',
  'source:query_params',
  'source:querystring.parse',
  'source:raw',
  'source:read',
  'source:read_string',
  'source:readline',
  'source:receive_json',
  'source:receive_text',
  'source:redis.get',
  'source:redis.mget',
  'source:redis.xread',
  'source:req.body',
  'source:req.cookies',
  'source:req.file',
  'source:req.files',
  'source:req.get',
  'source:req.headers',
  'source:req.ip',
  'source:req.ips',
  'source:req.method',
  'source:req.params',
  'source:req.query',
  'source:req.route.path',
  'source:req.url',
  'source:request',
  'source:request.body',
  'source:request.headers',
  'source:request.params',
  'source:request.query',
  'source:requestMessage',
  'source:sessionStorage',
  'source:set',
  'source:sql',
  'source:stream',
  'source:test_a',
  'source:this.ctx.args',
  'source:this.ctx.params',
  'source:this.ctx.queries',
  'source:this.ctx.query',
  'source:this.ctx.request',
  'source:this.ctx.user.userId',
  'source:this.ctx.userId',
  'source:this.route.params',
  'source:this.route.query',
  'source:url.parse.query',
  'source:urlopen',
  'source:useLocation',
  'source:useParams',
  'source:useRoute.params',
  'source:useRoute.query',
  'source:useSearchParams',
  'source:userId',
  'source:value',
  'source:values',
  'source:view_args',
  'source:window.name',
]

const referenceSnapshots: Record<string, { files: number; identities: number; sha256: string; additions: string[] }> = {
  baseline: {
    files: 11,
    identities: 1031,
    sha256: 'ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675',
    additions: [],
  },
  PR4: {
    files: 12,
    identities: 1044,
    sha256: 'a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da',
    additions: [
      'sanitizer:Number',
      'sanitizer:encodeURIComponent',
      'sanitizer:parseInt',
      'sanitizer:path.basename',
      'sink:NextResponse.redirect',
      'sink:fs.promises.readFile',
      'sink:fs/promises.readFile',
      'sink:http.get',
      'sink:next/navigation.redirect',
      'sink:next/server.NextResponse.redirect',
      'sink:res.redirect',
      'source:next/headers.cookies',
      'source:next/headers.headers',
    ],
  },
  PR29: {
    files: 14,
    identities: 1069,
    sha256: '4b23a54dc40eac59b7808832a6f022d7d11f8e7501c95bcb7b042158fdefb487',
    additions: [
      'callee:Class:forName',
      'callee:Integer:parseInt',
      'callee:ProcessBuilder:command',
      'callee:jakarta.servlet.http.Cookie:getValue',
      'callee:jakarta.servlet.http.HttpServletResponse:sendRedirect',
      'callee:java.io.PrintWriter:print',
      'callee:java.nio.file.Files:readAllBytes',
      'callee:java.nio.file.Files:write',
      'callee:org.owasp.esapi.Encoder:encodeForHTML',
      'callee:org.springframework.http.HttpHeaders:getFirst',
      'callee:org.springframework.http.server.reactive.ServerHttpRequest:getQueryParams',
      'callee:org.springframework.web.client.RestTemplate:getForObject',
      'callee:org.springframework.web.multipart.MultipartFile:getOriginalFilename',
      'callee:org.springframework.web.util.HtmlUtils:htmlEscape',
      'sanitizer:DOMPurify.sanitize',
      'sanitizer:encodeForHTML',
      'sanitizer:encodeURIComponent',
      'sanitizer:htmlEscape',
      'sanitizer:parseInt',
      'sanitizer:path.basename',
      'sanitizer:validator.escape',
      'sink:Function',
      'sink:command',
      'sink:document.write',
      'sink:forName',
      'sink:getForObject',
      'sink:knex.raw',
      'sink:readAllBytes',
      'sink:res.redirect',
      'sink:sendRedirect',
      'sink:write',
      'source:Request.input',
      'source:Request.query',
      'source:getFirst',
      'source:getOriginalFilename',
      'source:getQueryParams',
      'source:getValue',
      'source:searchParams.get',
    ],
  },
  PR36: {
    files: 15,
    identities: 1110,
    sha256: '29f06b0437e72e2efd9c08f6250f40c859cd0d5a50cce7b08dda0dffbbdf1ffe',
    additions: [
      'callee:Doctrine\\DBAL\\Connection:executeStatement',
      'callee:GuzzleHttp\\Client:requestAsync',
      'callee:Illuminate\\Database\\Query\\Builder:whereRaw',
      'callee:Laminas\\Escaper\\Escaper:escapeHtml',
      'callee:Symfony\\Component\\HttpFoundation\\Response:setContent',
      'callee:Twig\\Environment:createTemplate',
      'callee:graphql.schema.DataFetchingEnvironment:getArgument',
      'callee:groovy.lang.GroovyShell:evaluate',
      'callee:io.netty.handler.codec.http.HttpRequest:uri',
      'callee:jakarta.servlet.http.HttpServletResponse:setHeader',
      'callee:java.net.URLEncoder:encode',
      'callee:java.util.regex.Pattern:compile',
      'callee:javax.servlet.jsp.JspWriter:println',
      'callee:okhttp3.Request.Builder:url',
      'callee:org.hibernate.Session:createNativeQuery',
      'callee:org.owasp.encoder.Encode:forHtml',
      'callee:org.springframework.http.server.reactive.ServerHttpRequest:getHeaders',
      'callee:org.springframework.web.reactive.function.client.WebClient.UriSpec:uri',
      'callee:org.yaml.snakeyaml.Yaml:loadAs',
      'sanitizer:Pattern.quote',
      'sanitizer:RegExp.escape',
      'sanitizer:_.escape',
      'sanitizer:e',
      'sanitizer:encode',
      'sanitizer:escapeHtml',
      'sanitizer:forHtml',
      'sanitizer:he.encode',
      'sanitizer:html.escape',
      'sanitizer:markupsafe.escape',
      'sanitizer:re.escape',
      'sanitizer:shlex.quote',
      'sink:Blade.render',
      'sink:DB.raw',
      'sink:DB.select',
      'sink:Handlebars.SafeString',
      'sink:compile',
      'sink:createNativeQuery',
      'sink:createTemplate',
      'sink:evaluate',
      'sink:executeStatement',
      'sink:flask.make_response',
      'sink:flask.render_template_string',
      'sink:globalThis.RegExp',
      'sink:got.get',
      'sink:httpx.get',
      'sink:jinja2.Template',
      'sink:knex.schema.raw',
      'sink:loadAs',
      'sink:pickle.load',
      'sink:println',
      'sink:prisma.$executeRawUnsafe',
      'sink:re.compile',
      'sink:requestAsync',
      'sink:setContent',
      'sink:setHeader',
      'sink:sqlalchemy.text',
      'sink:subprocess.check_output',
      'sink:subprocess.getoutput',
      'sink:undici.request',
      'sink:uri',
      'sink:url',
      'sink:vm.compileFunction',
      'sink:whereRaw',
      'sink:yaml.unsafe_load',
      'source:Request.cookie',
      'source:Request.header',
      'source:ctx.request.querystring',
      'source:getArgument',
      'source:getHeaders',
      'source:request.cookies',
      'source:request.getContent',
      'source:request.getPayload',
      'source:request.get_data',
      'source:request.get_signed_cookie',
      'source:request.headers.get',
      'source:request.nextUrl.searchParams',
      'source:request.query_params.get',
      'source:request.raw.url',
      'source:uri',
    ],
  },
  PR43: {
    files: 15,
    identities: 1122,
    sha256: '1fe0bac116d237ba93408bc2944969c8faa72d99d96861857c980ac9101e33a7',
    additions: [
      'callee:*fiber.Ctx:GetReqHeaders',
      'callee:*fiber.Ctx:Queries',
      'callee:*http.Request:PathValue',
      'callee:*net.Dialer:DialContext',
      'callee:*template.Template:Parse',
      'callee:echo.Context:HTMLBlob',
      'callee:echo.Context:QueryParam',
      'callee:html:EscapeString',
      'callee:java.lang.ClassLoader:loadClass',
      'callee:java.lang.reflect.Method:invoke',
      'callee:java.nio.file.Files:delete',
      'callee:java.nio.file.Files:readString',
      'callee:javax.naming.InitialContext:lookup',
      'callee:javax.naming.directory.DirContext:search',
      'callee:javax.servlet.http.HttpServletRequest:getCookies',
      'callee:javax.servlet.http.HttpServletRequest:getPathInfo',
      'callee:javax.servlet.jsp.JspWriter:append',
      'callee:javax.xml.ws.WebServiceContext:getMessageContext',
      'callee:net/http:NewRequestWithContext',
      'callee:org.apache.commons.text.StringEscapeUtils:escapeHtml4',
      'callee:org.apache.velocity.app.VelocityEngine:mergeTemplate',
      'callee:org.owasp.encoder.Encode:forHtmlContent',
      'callee:org.springframework.ldap.support.LdapEncoder:filterEncode',
      'callee:org.springframework.web.client.RestTemplate:getForEntity',
      'callee:os:MkdirAll',
      'callee:os:Open',
      'callee:os:Symlink',
      'callee:os:WriteFile',
      'callee:regexp:Compile',
      'callee:regexp:QuoteMeta',
      'callee:text/template:HTMLEscapeString',
      'sanitizer:EscapeString',
      'sanitizer:HTMLEscapeString',
      'sanitizer:QuoteMeta',
      'sanitizer:bleach.clean',
      'sanitizer:django.utils.html.escape',
      'sanitizer:entities.escapeText',
      'sanitizer:escapeHtml4',
      'sanitizer:filterEncode',
      'sanitizer:forHtmlContent',
      'sanitizer:sanitizeHtml',
      'sanitizer:xml.sax.saxutils.escape',
      'sanitizer:xss',
      'sink:Compile',
      'sink:DialContext',
      'sink:HTMLBlob',
      'sink:MkdirAll',
      'sink:NewRequestWithContext',
      'sink:Open',
      'sink:Parse',
      'sink:Symlink',
      'sink:WriteFile',
      'sink:aiohttp.ClientSession.get',
      'sink:append',
      'sink:axios.request',
      'sink:child_process.execFileSync',
      'sink:delete',
      'sink:django.utils.safestring.mark_safe',
      'sink:fs.promises.unlink',
      'sink:fs.promises.writeFile',
      'sink:getForEntity',
      'sink:importlib.import_module',
      'sink:invoke',
      'sink:loadClass',
      'sink:lodash.template',
      'sink:lookup',
      'sink:lxml.etree.fromstring',
      'sink:mako.template.Template',
      'sink:mergeTemplate',
      'sink:mssql.Request.batch',
      'sink:pug.render',
      'sink:readString',
      'sink:reply.send',
      'sink:search',
      'sink:shutil.rmtree',
      'sink:tarfile.TarFile.extractall',
      'sink:xml.dom.minidom.parseString',
      'sink:zipfile.ZipFile.extractall',
      'source:GetReqHeaders',
      'source:PathValue',
      'source:Queries',
      'source:QueryParam',
      'source:args.input',
      'source:event.data',
      'source:getCookies',
      'source:getMessageContext',
      'source:getPathInfo',
      'source:request.COOKIES.get',
      'source:request.META.get',
      'source:request.match_info.get',
      'source:request.payload',
    ],
  },
  PR51: {
    files: 15,
    identities: 1117,
    sha256: '7aa335aca689bad97d8d640e66d72c1054ffb9ca81f45e616cc84c6a9c8fc7b4',
    additions: [
      'callee:fmt:Fprint',
      'callee:go/parser:ParseExpr',
      'callee:html/template:HTMLEscaper',
      'callee:io.vertx.core.http.HttpServerRequest:getParam',
      'callee:io.vertx.ext.web.RoutingContext:getBodyAsString',
      'callee:io.vertx.ext.web.RoutingContext:pathParam',
      'callee:java.io.PrintWriter:format',
      'callee:java.net.URLClassLoader:newInstance',
      'callee:java.nio.file.Files:deleteIfExists',
      'callee:java.nio.file.Files:readAttributes',
      'callee:java.sql.Statement:addBatch',
      'callee:java.sql.Statement:executeUpdate',
      'callee:net:Dial',
      'callee:org.owasp.encoder.Encode:forHtmlAttribute',
      'callee:org.owasp.encoder.Encode:forHtmlUnquotedAttribute',
      'callee:org.owasp.esapi.Encoder:encodeForHTMLAttribute',
      'callee:org.springframework.expression.ExpressionParser:parseExpression',
      'callee:org.springframework.jdbc.core.JdbcTemplate:queryForList',
      'callee:os/exec:LookPath',
      'callee:os:Chdir',
      'callee:os:Chmod',
      'callee:os:Link',
      'callee:os:Truncate',
      'callee:regexp:MustCompile',
      'callee:strconv:Quote',
      'callee:strconv:QuoteToASCII',
      'sanitizer:HTMLEscaper',
      'sanitizer:Quote',
      'sanitizer:QuoteToASCII',
      'sanitizer:django.utils.html.conditional_escape',
      'sanitizer:encodeForHTMLAttribute',
      'sanitizer:esc_attr',
      'sanitizer:esc_html',
      'sanitizer:esc_textarea',
      'sanitizer:forHtmlAttribute',
      'sanitizer:forHtmlUnquotedAttribute',
      'sanitizer:nh3.clean',
      'sanitizer:tornado.escape.xhtml_escape',
      'sink:Chdir',
      'sink:Chmod',
      'sink:Dial',
      'sink:Fprint',
      'sink:Link',
      'sink:LookPath',
      'sink:MustCompile',
      'sink:ParseExpr',
      'sink:Socket',
      'sink:Truncate',
      'sink:addBatch',
      'sink:deleteIfExists',
      'sink:executeUpdate',
      'sink:format',
      'sink:gzopen',
      'sink:highlight_file',
      'sink:httpx.post',
      'sink:httpx.put',
      'sink:jinja2.Environment.from_string',
      'sink:ldap_modify',
      'sink:lxml.etree.XML',
      'sink:marshal.loads',
      'sink:newInstance',
      'sink:parseExpression',
      'sink:parse_ini_file',
      'sink:pg_prepare',
      'sink:pg_send_query',
      'sink:pg_send_query_params',
      'sink:print_r',
      'sink:queryForList',
      'sink:readAttributes',
      'sink:readgzfile',
      'sink:sanic.response.html',
      'sink:shelve.open',
      'sink:tempfile.mktemp',
      'sink:urllib.request.urlretrieve',
      'source:chi.URLParam',
      'source:ctx.PostBody',
      'source:ctx.UserValue',
      'source:getBodyAsString',
      'source:getParam',
      'source:pathParam',
      'source:request.args.get',
      'source:request.form.get',
      'source:request.getParsedBody',
      'source:request.getQueryParam',
      'source:request.getServerParam',
      'source:request.get_cookie',
    ],
  },
}

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${settings[language].slug}_cloudnative_ext5.json`)
}

function readPacks(file: string): Pack[] {
  const data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))
  return Array.isArray(data) ? data : [data]
}

function entries(pack: Pack): { kind: Kind; rule: Rule }[] {
  const flatten = (group: Rule[] | Record<string, Rule[]> | undefined) =>
    Array.isArray(group) ? group : Object.values(group || {}).flat()
  return (['source', 'sink', 'sanitizer'] as Kind[]).flatMap((kind) =>
    flatten(kind === 'source' ? pack.sources : kind === 'sink' ? pack.sinks : pack.sanitizers).map((rule) => ({
      kind,
      rule,
    }))
  )
}

// These independent projections deliberately ignore language, checker ID,
// attributes, argument selections and type variants when comparing kind/fsig.
function identities(kind: Kind, rule: Rule): string[] {
  return [
    ...(rule.fsig ? [`${kind}:${rule.fsig}`] : []),
    ...(rule.calleeType && rule.fsig ? [`callee:${rule.calleeType}:${rule.fsig}`] : []),
    ...(kind === 'source' && rule.path ? [`source:${rule.path}`] : []),
  ]
}

function digest(keys: Iterable<string>): string {
  return createHash('sha256')
    .update([...new Set(keys)].sort().join('\n'))
    .digest('hex')
}

function referenceInventory(readLive = true) {
  const prior = new Set<string>()
  const available = new Set<string>()
  const audit: {
    reference: string
    mode: string
    files: number
    identities: number
    inventorySHA256: string
    contentSHA256?: string
  }[] = []
  const snapshots = new Map<string, Set<string>>()
  for (const [label, snapshot] of Object.entries(referenceSnapshots)) {
    const keys = new Set([...baselineSnapshot, ...snapshot.additions])
    assert.strictEqual(keys.size, snapshot.identities, `${label} snapshot count`)
    assert.strictEqual(digest(keys), snapshot.sha256, `${label} snapshot checksum`)
    snapshots.set(label, keys)
    for (const key of keys) prior.add(key)
  }
  const inspect = (label: string, files: { name: string; text: string }[]) => {
    assert.ok(files.length, `empty ${label} reference`)
    const keys = new Set<string>()
    for (const file of files) {
      const parsed = JSON.parse(file.text.replace(/^\uFEFF/, ''))
      for (const pack of Array.isArray(parsed) ? parsed : [parsed])
        for (const { kind, rule } of entries(pack)) for (const key of identities(kind, rule)) keys.add(key)
    }
    for (const key of snapshots.get(label) || []) assert.ok(keys.has(key), `${label} lost snapshot rule: ${key}`)
    for (const key of keys) prior.add(key)
    available.add(label)
    audit.push({
      reference: label,
      mode: 'live',
      files: files.length,
      identities: keys.size,
      inventorySHA256: digest(keys),
      contentSHA256: createHash('sha256')
        .update(
          files
            .map((file) => `${file.name}:${createHash('sha256').update(file.text).digest('hex')}`)
            .sort()
            .join('\n')
        )
        .digest('hex'),
    })
  }
  const inspectDirectory = (label: string, directory: string, explicit = false) => {
    if (explicit) assert.ok(fs.existsSync(directory), `missing explicit ${label}: ${directory}`)
    if (!fs.existsSync(directory)) return
    const additions = new Set(languages.map((language) => path.basename(packPath(language))))
    const files = fs
      .readdirSync(directory)
      .filter((name) => name.endsWith('.json') && (label !== 'checkout' || !additions.has(name)))
      .sort()
    inspect(
      label,
      files.map((name) => ({ name, text: fs.readFileSync(path.join(directory, name), 'utf8') }))
    )
  }
  if (readLive) {
    inspectDirectory('checkout', path.join(root, 'resource/example-rule-config'))
    for (const [label, env, directory] of [
      ['baseline', 'YASA_BASELINE_ROOT', 'worktrees/baseline'],
      ['PR29', 'YASA_PR29_ROOT', 'worktrees-wave12/pr29'],
      ['PR36', 'YASA_PR36_ROOT', 'worktrees-wave14/pr36'],
      ['PR43', 'YASA_PR43_ROOT', 'worktrees-wave16/pr43'],
      ['PR51', 'YASA_PR51_ROOT', 'worktrees-wave18/pr51'],
    ])
      inspectDirectory(
        label,
        path.join(process.env[env] || path.resolve(root, '../..', directory), 'resource/example-rule-config'),
        !!process.env[env]
      )
    if (process.env.YASA_PR4_ROOT)
      inspectDirectory('PR4', path.join(process.env.YASA_PR4_ROOT, 'resource/example-rule-config'), true)
    else {
      const tree = spawnSync('git', ['ls-tree', '-r', '--name-only', '1ca2046', 'resource/example-rule-config'], {
        cwd: root,
        encoding: 'utf8',
      })
      if (tree.status === 0) {
        inspect(
          'PR4',
          tree.stdout
            .trim()
            .split(/\r?\n/)
            .filter((name) => name.endsWith('.json'))
            .map((name) => {
              const result = spawnSync('git', ['show', `1ca2046:${name}`], {
                cwd: root,
                encoding: 'utf8',
                maxBuffer: 4 * 1024 * 1024,
              })
              assert.strictEqual(result.status, 0, result.stderr)
              return { name, text: result.stdout }
            })
        )
      }
    }
  }
  for (const [label, snapshot] of Object.entries(referenceSnapshots)) {
    if (readLive && process.env.YASA_REQUIRE_ALL_REFERENCES === '1')
      assert.ok(available.has(label), `missing live ${label}`)
    if (!available.has(label))
      audit.push({
        reference: label,
        mode: 'snapshot',
        files: snapshot.files,
        identities: snapshot.identities,
        inventorySHA256: snapshot.sha256,
      })
  }
  return { prior, audit, available }
}

const sources: Record<Language, { name: string; expression: string }[]> = {
  go: [
    { name: 'args.Peek', expression: 'string(args.Peek("input"))' },
    { name: 'header.PeekCookie', expression: 'string(header.PeekCookie("input"))' },
    { name: 'uri.LastPathSegment', expression: 'string(uri.LastPathSegment())' },
  ],
  python: [
    { name: 'request.get_body_argument', expression: 'request.get_body_argument("input")' },
    { name: 'request.get_query_argument', expression: 'request.get_query_argument("input")' },
    { name: 'request.get_header', expression: 'request.get_header("X-Input")' },
  ],
  java: [
    { name: 'getQueryString', expression: 'request.getQueryString()' },
    { name: 'getServletPath', expression: 'request.getServletPath()' },
    { name: 'getRequestURI', expression: 'request.getRequestURI()' },
  ],
  javascript: [
    { name: 'event.rawPath', expression: 'event.rawPath' },
    { name: 'event.rawQueryString', expression: 'event.rawQueryString' },
    { name: 'event.requestContext.http.path', expression: 'event.requestContext.http.path' },
  ],
}

const sinks: Record<Language, SinkCase[]> = {
  go: [
    { name: 'Mkdir', call: (v) => `os.Mkdir(${v}, 0700)` },
    { name: 'Chown', call: (v) => `os.Chown(${v}, 1000, 1000)` },
    { name: 'Lchown', call: (v) => `os.Lchown(${v}, 1000, 1000)` },
    { name: 'Readlink', call: (v) => `os.Readlink(${v})` },
    { name: 'Lstat', call: (v) => `os.Lstat(${v})` },
    { name: 'Listen', call: (v) => `net.Listen("tcp", ${v})` },
    { name: 'Redirect', call: (v) => `http.Redirect(writer, nil, ${v}, 302)` },
    { name: 'MatchString', call: (v) => `regexp.MatchString(${v}, "fixed-example")` },
    { name: 'ParseExprFrom', call: (v) => `parser.ParseExprFrom(token.NewFileSet(), "fixture", ${v}, 0)` },
  ],
  python: [
    { name: 'os.unlink', call: (v) => `os.unlink(${v})` },
    { name: 'os.rmdir', call: (v) => `os.rmdir(${v})` },
    { name: 'shutil.copyfile', call: (v) => `shutil.copyfile(${v}, "fixed-target")` },
    { name: 'httpx.delete', call: (v) => `httpx.delete(${v})` },
    { name: 'httpx.patch', call: (v) => `httpx.patch(${v})` },
    { name: 'requests.request', call: (v) => `requests.request("GET", ${v})` },
    { name: 'regex.compile', call: (v) => `regex.compile(${v})` },
    { name: 'lxml.etree.parse', call: (v) => `lxml.etree.parse(${v})` },
    { name: 'starlette.responses.HTMLResponse', call: (v) => `starlette.responses.HTMLResponse(${v})` },
  ],
  java: [
    { name: 'executeLargeUpdate', call: (v) => `statement.executeLargeUpdate(${v});` },
    { name: 'newInputStream', call: (v) => `Files.newInputStream(Path.of(${v}));` },
    { name: 'newOutputStream', call: (v) => `Files.newOutputStream(Path.of(${v}));` },
    { name: 'createDirectory', call: (v) => `Files.createDirectory(Path.of(${v}));` },
    { name: 'createDirectories', call: (v) => `Files.createDirectories(Path.of(${v}));` },
    { name: 'exchange', call: (v) => `client.exchange(${v}, HttpMethod.GET, null, String.class);` },
    { name: 'postForObject', call: (v) => `client.postForObject(${v}, "fixed-body", String.class);` },
    { name: 'lookupLink', call: (v) => `naming.lookupLink(${v});` },
    { name: 'body', call: (v) => `response.body(${v});` },
  ],
  javascript: [
    { name: 'fs.promises.rm', call: (v) => `fs.promises.rm(${v});` },
    { name: 'fs.promises.mkdir', call: (v) => `fs.promises.mkdir(${v});` },
    { name: 'fs.promises.copyFile', call: (v) => `fs.promises.copyFile(${v}, "fixed-target");` },
    { name: 'fs.promises.rename', call: (v) => `fs.promises.rename(${v}, "fixed-target");` },
    { name: 'fs.promises.access', call: (v) => `fs.promises.access(${v});` },
    { name: 'axios.delete', call: (v) => `axios.delete(${v});` },
    { name: 'axios.put', call: (v) => `axios.put(${v}, "fixed-body");` },
    { name: 'undici.fetch', call: (v) => `undici.fetch(${v});` },
    { name: 'h3.send', call: (v) => `h3.send(responseEvent, ${v});` },
  ],
}

const sanitizers: Record<Language, SanitizerCase[]> = {
  go: [
    {
      id: 'ext5.go.string-literal',
      expression: (v) => `strconv.QuoteToGraphic(${v})`,
      sink: 'ParseExprFrom',
      wrongSink: 'Mkdir',
    },
    {
      id: 'ext5.go.rune-literal',
      expression: (v) => `strconv.QuoteRune(${v}Rune)`,
      sink: 'ParseExprFrom',
      wrongSink: 'Mkdir',
    },
    {
      id: 'ext5.go.ascii-rune-literal',
      expression: (v) => `strconv.QuoteRuneToASCII(${v}Rune)`,
      sink: 'ParseExprFrom',
      wrongSink: 'Mkdir',
    },
  ],
  python: [
    {
      id: 'ext5.python.markup-escape',
      expression: (v) => `markupsafe.Markup.escape(${v})`,
      sink: 'starlette.responses.HTMLResponse',
      wrongSink: 'os.unlink',
    },
    {
      id: 'ext5.python.quoted-attribute',
      expression: (v) => `xml.sax.saxutils.quoteattr(${v})`,
      sink: 'starlette.responses.HTMLResponse',
      wrongSink: 'os.unlink',
    },
    {
      id: 'ext5.python.json-script',
      expression: (v) => `django.utils.html.json_script(${v})`,
      sink: 'starlette.responses.HTMLResponse',
      wrongSink: 'os.unlink',
    },
  ],
  java: [
    {
      id: 'ext5.java.decimal-html',
      expression: (v) => `HtmlUtils.htmlEscapeDecimal(${v})`,
      sink: 'body',
      wrongSink: 'executeLargeUpdate',
    },
    {
      id: 'ext5.java.hex-html',
      expression: (v) => `HtmlUtils.htmlEscapeHex(${v})`,
      sink: 'body',
      wrongSink: 'executeLargeUpdate',
    },
    {
      id: 'ext5.java.html5',
      expression: (v) => `HtmlEscape.escapeHtml5(${v})`,
      sink: 'body',
      wrongSink: 'executeLargeUpdate',
    },
  ],
  javascript: [
    {
      id: 'ext5.js.xml-entities',
      expression: (v) => `entities.encodeXML(${v})`,
      sink: 'h3.send',
      wrongSink: 'fs.promises.rm',
    },
    {
      id: 'ext5.js.html-entities',
      expression: (v) => `entities.encodeHTML(${v})`,
      sink: 'h3.send',
      wrongSink: 'fs.promises.rm',
    },
    { id: 'ext5.js.he-escape', expression: (v) => `he.escape(${v})`, sink: 'h3.send', wrongSink: 'fs.promises.rm' },
  ],
}

function call(language: Language, name: string, value: string): string {
  const sink = sinks[language].find((candidate) => candidate.name === name)
  assert.ok(sink, `missing fixture for ${language}:${name}`)
  return sink.call(value)
}

function cases(language: Language): Case[] {
  const declare = (expression: string) =>
    language === 'java'
      ? `String input = ${expression};`
      : language === 'go'
        ? `input := ${expression}`
        : language === 'javascript'
          ? `let input = ${expression};`
          : `input = ${expression}`
  const end = language === 'java' || language === 'javascript' ? ';' : ''
  const declared = declare(sources[language][0].expression)
  const matrix: Case[] = [
    ...sources[language].map((source, index) => ({
      name: `Source${index}`,
      body: `${declare(source.expression)}\n${sinks[language][0].call('input')}`,
      sink: sinks[language][0].name,
    })),
    ...sinks[language].flatMap((sink, index) => [
      { name: `Sink${index}`, body: `${declared}\n${sink.call('input')}`, sink: sink.name },
      { name: `Constant${index}`, body: `${declared}\n${sink.call('"fixed-example"')}`, clean: true },
    ]),
    ...sanitizers[language].flatMap((sanitizer, index) => {
      const before =
        language === 'go' && index > 0 ? `${declared}\ninputRune, _ := utf8.DecodeRuneInString(input)` : declared
      return [
        {
          name: `Sanitized${index}`,
          body: `${before}\n${call(language, sanitizer.sink, sanitizer.expression('input'))}`,
          sink: sanitizer.sink,
          sanitizer: sanitizer.id,
        },
        {
          name: `WrongContext${index}`,
          body: `${before}\n${call(language, sanitizer.wrongSink, sanitizer.expression('input'))}`,
          sink: sanitizer.wrongSink,
        },
        {
          name: `IgnoredReturn${index}`,
          body: `${before}\n${sanitizer.expression('input')}${end}\n${call(language, sanitizer.sink, 'input')}`,
          sink: sanitizer.sink,
        },
      ]
    }),
    {
      name: 'Reassigned',
      body: `${declared}\ninput = "fixed-example"${end}\n${sinks[language][0].call('input')}`,
      clean: true,
    },
  ]
  if (language === 'go')
    matrix.push({ name: 'Unselected', body: `${declared}\nregexp.MatchString("fixed-pattern", input)`, clean: true })
  if (language === 'python') {
    matrix.push({
      name: 'Unselected',
      body: `${declared}\nhttpx.patch("https://example.invalid", data=input)`,
      clean: true,
    })
    matrix.push({
      name: 'CopyDestination',
      body: `${declared}\nshutil.copyfile("fixed-source", input)`,
      sink: 'shutil.copyfile',
    })
    matrix.push({
      name: 'CustomEntities',
      body: `${declared}\nstarlette.responses.HTMLResponse(xml.sax.saxutils.quoteattr(input, {"x": "y"}))`,
      sink: 'starlette.responses.HTMLResponse',
    })
  }
  if (language === 'java')
    matrix.push({
      name: 'Unselected',
      body: `${declared}\nclient.postForObject("https://example.invalid", input, String.class);`,
      clean: true,
    })
  if (language === 'javascript') {
    matrix.push({ name: 'Unselected', body: `${declared}\naxios.put("https://example.invalid", input);`, clean: true })
    matrix.push({
      name: 'CopyDestination',
      body: `${declared}\nfs.promises.copyFile("fixed-source", input);`,
      sink: 'fs.promises.copyFile',
    })
    matrix.push({
      name: 'RenameDestination',
      body: `${declared}\nfs.promises.rename("fixed-source", input);`,
      sink: 'fs.promises.rename',
    })
    matrix.push({
      name: 'CustomOptions',
      body: `${declared}\nh3.send(responseEvent, entities.encodeHTML(input, { mode: "specialChars" }));`,
      sink: 'h3.send',
    })
  }
  return matrix
}

function filename(language: Language, name: string): string {
  // Both JS and TS are parsed in the same three real JavaScriptAnalyzer scans.
  const extension = language === 'javascript' && /[13579]$/.test(name) ? 'ts' : settings[language].extension
  return `${name}.${extension}`
}

function fixture(language: Language, name: string, body: string): string {
  if (language === 'go')
    return `package main
import ("github.com/valyala/fasthttp"; "os"; "net"; "net/http"; "regexp"; "go/parser"; "go/token"; "strconv"; "unicode/utf8")
func ${name}(args *fasthttp.Args, header *fasthttp.RequestHeader, uri *fasthttp.URI, writer http.ResponseWriter) {
${body}
}
`
  if (language === 'python')
    return `import os, shutil, httpx, requests, regex, lxml.etree, starlette.responses, markupsafe, xml.sax.saxutils, django.utils.html
def run(request):
${body
  .split('\n')
  .map((line) => `    ${line}`)
  .join('\n')}
`
  if (language === 'javascript')
    return `const fs = require('fs');
const axios = require('axios');
const undici = require('undici');
const h3 = require('h3');
const entities = require('entities');
const he = require('he');
function run(event${filename(language, name).endsWith('.ts') ? ': any' : ''}, responseEvent${filename(language, name).endsWith('.ts') ? ': any' : ''}) {
${body}
}
module.exports = { run };
`
  return `package ext5;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.Statement;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.naming.Context;
import org.springframework.web.client.RestTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity.BodyBuilder;
import org.springframework.web.util.HtmlUtils;
import org.unbescape.html.HtmlEscape;
public class ${name} {
  public static void run(HttpServletRequest request, Statement statement, RestTemplate client,
    Context naming, BodyBuilder response) throws Exception {
${body}
  }
}
`
}

function tags(finding: Finding): string[] {
  return (finding.matchedSanitizerTags ? JSON.parse(finding.matchedSanitizerTags) : [])
    .map((tag: { id: string }) => tag.id)
    .sort()
}

// Real CLI only: fixtures are inert source text, never executed. Missing
// parsers and dropped entrypoints are hard failures, never skips or mock data.
function runCLI(
  language: Language,
  project: string,
  output: string,
  rules: Pack[],
  expectedEntries: number
): Finding[] {
  fs.mkdirSync(output, { recursive: true })
  const configFile = path.join(output, 'rules.json')
  const cliFile = path.join(output, 'cli.json')
  fs.writeFileSync(configFile, JSON.stringify(rules))
  fs.writeFileSync(
    cliFile,
    JSON.stringify({
      language,
      analyzer: settings[language].analyzer,
      checkerIds: [settings[language].checker, 'sanitizer'],
      checkerPackIds: [],
      loadDefaultRule: false,
      loadExternalRule: true,
      logLevel: 'error',
      logDir: path.join(output, 'logs/yasa'),
      loadContextEnvironment: false,
      saveContextEnvironment: false,
      miniSaveContextEnvironment: false,
      workerCount: 1,
    })
  )
  const args = [
    '--require',
    'tsx/cjs',
    path.join(root, 'src/main.ts'),
    '--configFilePath',
    cliFile,
    '--ruleConfigFile',
    configFile,
    '--entrypointMode',
    language === 'go' ? 'SELF_COLLECT' : 'ONLY_CUSTOM',
    '--report',
    output,
    '--intermediate-dir',
    path.join(output, 'intermediate'),
    project,
  ]
  if (language === 'go' || language === 'python') {
    const binary = process.env[language === 'go' ? 'YASA_UAST4GO' : 'YASA_UAST4PY']
    const sdk = binary || process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
    assert.ok(
      fs.existsSync(sdk),
      `missing real ${language} parser: set YASA_UAST_SDK_PATH or YASA_UAST4${language === 'go' ? 'GO' : 'PY'}`
    )
    args.push('--uastSDKPath', sdk)
  }
  const result = spawnSync(process.execPath, args, {
    cwd: output,
    encoding: 'utf8',
    timeout: 240000,
    maxBuffer: 16 * 1024 * 1024,
    env: { ...process.env, NODE_OPTIONS: '--max-old-space-size=4096' },
  })
  const transcript = `${result.stdout || ''}\n${result.stderr || ''}`
  fs.writeFileSync(path.join(output, 'cli.log'), transcript)
  assert.ifError(result.error)
  assert.strictEqual(result.status, 0, transcript.slice(-12000))
  assert.ok(
    !/Error occurred|failed to parse|unmatched.*entrypoint|entrypoints?.*unmatched|EntryPoints are not found/i.test(
      transcript
    ),
    transcript.slice(-12000)
  )
  const summaries = fs
    .readFileSync(path.join(output, 'yasa-diagnostics-log.txt'), 'utf8')
    .trim()
    .split(/\r?\n/)
    .map((line) => JSON.parse(line))
    .filter((entry) => entry.log_key === 'scan_summary')
  assert.strictEqual(summaries.length, 1, 'missing completed scan summary')
  const summary = JSON.parse(summaries[0].string3)
  assert.strictEqual(summary.entryPointCount, expectedEntries, 'CLI dropped configured fixture entrypoints')
  const sarifPath = path.join(output, 'report.sarif')
  if (!fs.existsSync(sarifPath)) {
    assert.strictEqual(summary.findingCount, 0)
    return []
  }
  const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
  assert.strictEqual(sarif.version, '2.1.0')
  assert.strictEqual(sarif.runs.length, 1)
  assert.ok(Array.isArray(sarif.runs[0].results))
  assert.strictEqual(summary.findingCount, sarif.runs[0].results.length)
  return sarif.runs[0].results
}

describe('Extended cloud-native RuleConfigs batch 5', function () {
  this.timeout(780000)
  let Config: any
  let Rules: any
  let Checker: any
  let SanitizerChecker: any
  let savedConfig: Record<string, unknown>
  let savedRules: unknown[]
  let savedReady: boolean
  let savedSanitizers: unknown
  let savedMatches: Map<unknown, unknown>
  let inventory: ReturnType<typeof referenceInventory>

  before(() => {
    fs.mkdirSync(artifacts, { recursive: true })
    Config = require('../../src/config')
    savedConfig = { ...Config }
    Config.logDir = path.join(artifacts, 'loader-logs/yasa')
    Config.logLevel = 'error'
    Rules = require('../../src/checker/common/rules-basic-handler')
    Checker = require('../../src/checker/common/checker')
    SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
    savedRules = [...Rules.getRules()]
    savedReady = Rules.getPreprocessReady()
    savedSanitizers = SanitizerChecker.sanitizerMap
    savedMatches = new Map(SanitizerChecker.matchSanitizerResultMap)
    inventory = referenceInventory()
    fs.writeFileSync(path.join(artifacts, `dedup-${process.platform}.json`), JSON.stringify(inventory.audit, null, 2))
  })

  after(() => {
    if (Rules) {
      Rules.getRules().splice(0, Rules.getRules().length, ...savedRules)
      Rules.setPreprocessReady(savedReady)
    }
    if (SanitizerChecker) {
      SanitizerChecker.sanitizerMap = savedSanitizers
      SanitizerChecker.matchSanitizerResultMap.clear()
      for (const [key, value] of savedMatches) SanitizerChecker.matchSanitizerResultMap.set(key, value)
    }
    if (savedConfig) {
      for (const key of Object.keys(Config)) if (!(key in savedConfig)) delete Config[key]
      Object.assign(Config, savedConfig)
    }
  })

  it('contains exactly 60 globally unique rules, 15 in each single-language pack', () => {
    const seen = new Set<string>()
    let count = 0
    for (const language of languages) {
      const all = entries(readPacks(packPath(language))[0])
      assert.strictEqual(all.length, 15)
      for (const { kind, rule } of all) {
        count++
        for (const id of identities(kind, rule)) {
          assert.ok(!seen.has(id), `batch self-duplicate: ${id}`)
          seen.add(id)
        }
      }
    }
    assert.strictEqual(count, 60)
    assert.strictEqual(seen.size, 87)
  })

  it('audits all six live references, with a complete portable snapshot for standalone checkouts', () => {
    const portable = referenceInventory(false)
    assert.strictEqual(portable.prior.size, 1334)
    assert.strictEqual(portable.audit.length, 6)
    assert.ok(portable.audit.every((row) => row.mode === 'snapshot'))
    for (const key of portable.prior) assert.ok(inventory.prior.has(key), `lost portable identity: ${key}`)
    for (const language of languages)
      for (const { kind, rule } of entries(readPacks(packPath(language))[0]))
        for (const key of identities(kind, rule)) assert.ok(!portable.prior.has(key), `snapshot collision: ${key}`)
    if (process.env.YASA_REQUIRE_ALL_REFERENCES === '1')
      for (const label of Object.keys(referenceSnapshots))
        assert.ok(inventory.available.has(label), `missing live ${label}`)
  })

  for (const language of languages)
    describe(language, () => {
      const packs = readPacks(packPath(language))
      const pack = packs[0]
      const all = entries(pack)
      before(() => {
        Config.ruleConfigFile = packPath(language)
        Rules.initRules()
        Rules.setPreprocessReady(true)
        SanitizerChecker.sanitizerMap = undefined
        SanitizerChecker.matchSanitizerResultMap.clear()
      })

      it('uses the exact analyzer contract and 3 sources / 9 sinks / 3 sanitizers', () => {
        assert.strictEqual(packs.length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, [settings[language].checker])
        assert.deepStrictEqual(Object.keys(pack.sources), [
          language === 'javascript' ? 'TaintSource' : 'FuncCallReturnValueTaintSource',
        ])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.ok(Array.isArray(pack.sanitizers))
        assert.deepStrictEqual(
          (['source', 'sink', 'sanitizer'] as Kind[]).map((kind) => all.filter((entry) => entry.kind === kind).length),
          [3, 9, 3]
        )
        assert.deepStrictEqual(
          Object.values(pack.sources)
            .flat()
            .map((rule) => rule.fsig || rule.path),
          sources[language].map((source) => source.name)
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink.map((rule) => rule.fsig),
          sinks[language].map((sink) => sink.name)
        )
        assert.deepStrictEqual(
          (pack.sanitizers as Rule[]).map((rule) => rule.id),
          sanitizers[language].map((sanitizer) => sanitizer.id)
        )
      })

      for (const { kind, rule } of all) {
        const id = identities(kind, rule)[0]
        it(`validates the supported schema of ${id}`, () => {
          const keys =
            kind === 'source'
              ? [rule.path ? 'path' : 'fsig', 'scopeFile', 'scopeFunc']
              : kind === 'sink'
                ? ['fsig', 'args', 'attribute']
                : ['id', 'sanitizerType', 'sanitizerScenario', 'fsig', 'args', 'argNum']
          if (rule.calleeType) keys.push('calleeType')
          if (rule.sanitizerIds) keys.push('sanitizerIds')
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.ok(typeof (rule.fsig || rule.path) === 'string' && (rule.fsig || rule.path)!.length)
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(rule.args?.length && rule.args.every((arg) => typeof arg === 'string' && /^\d+$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
          }
          if (kind === 'sink') {
            assert.ok(
              rule.attribute?.startsWith(
                language === 'python'
                  ? 'Python'
                  : language === 'java'
                    ? 'Java'
                    : language === 'javascript'
                      ? 'Nodejs'
                      : 'Go'
              )
            )
            for (const sanitizerId of rule.sanitizerIds || [])
              assert.strictEqual((pack.sanitizers as Rule[]).filter((s) => s.id === sanitizerId).length, 1)
          }
          if (kind === 'sanitizer') {
            assert.ok(rule.id?.startsWith(`ext5.${settings[language].slug}.`))
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
            assert.strictEqual(rule.argNum, 1)
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(pack.sinks.FuncCallTaintSink.some((sink) => sink.sanitizerIds?.includes(rule.id!)))
          }
        })
        it(`has no baseline/PR4/PR29/PR36/PR43/PR51 collision for ${id}`, () => {
          for (const key of identities(kind, rule)) assert.ok(!inventory.prior.has(key), `historical duplicate: ${key}`)
        })
        it(`loads ${id} unchanged through the production loader`, () => {
          const checker = new Checker(undefined, settings[language].checker)
          assert.deepStrictEqual(Rules.getRules(), [pack])
          assert.deepStrictEqual(checker.checkerRuleConfigContent, pack)
          assert.deepStrictEqual(SanitizerChecker.findAllSanitizers(), pack.sanitizers)
        })
      }

      describe('real analyzer CLI and SARIF 2.1.0', () => {
        const matrix = cases(language)
        let production: Finding[]
        let withoutSources: Finding[]
        let withoutSanitizers: Finding[]
        before(() => {
          const directory = fs.mkdtempSync(path.join(artifacts, `${language}-`))
          const project = path.join(directory, 'project')
          fs.mkdirSync(project)
          if (language === 'go') fs.writeFileSync(path.join(project, 'go.mod'), 'module example.test/ext5\n\ngo 1.20\n')
          const configured = readPacks(packPath(language))
          const entrypoints = matrix.map((testCase) => {
            const file = filename(language, testCase.name)
            fs.writeFileSync(path.join(project, file), fixture(language, testCase.name, testCase.body))
            return {
              filePath: language === 'java' ? '' : language === 'javascript' ? file : `/${file}`,
              functionName: language === 'go' ? testCase.name : 'run',
              ...(language === 'java' ? { packageName: `ext5.${testCase.name}` } : {}),
            }
          })
          if (language === 'go') {
            // Go's default checker returns before custom collection in
            // ONLY_CUSTOM mode. Exercise all cases through its real main
            // collector and assert every case's result. This base registers
            // main twice (main collection and callgraph boundary collection).
            fs.writeFileSync(
              path.join(project, 'main.go'),
              `package main\nimport "github.com/valyala/fasthttp"\nfunc main() {\n${matrix.map((testCase) => `${testCase.name}(&fasthttp.Args{}, &fasthttp.RequestHeader{}, &fasthttp.URI{}, nil)`).join('\n')}\n}\n`
            )
          }
          if (language !== 'go') configured[0].entrypoints = entrypoints
          const expectedEntries = language === 'go' ? 2 : matrix.length
          production = runCLI(language, project, path.join(directory, 'production'), configured, expectedEntries)
          const noSources = JSON.parse(JSON.stringify(configured)) as Pack[]
          noSources[0].sources = {}
          withoutSources = runCLI(
            language,
            project,
            path.join(directory, 'without-sources'),
            noSources,
            expectedEntries
          )
          const noSanitizers = JSON.parse(JSON.stringify(configured)) as Pack[]
          noSanitizers[0].sanitizers = []
          withoutSanitizers = runCLI(
            language,
            project,
            path.join(directory, 'without-sanitizers'),
            noSanitizers,
            expectedEntries
          )
          fs.writeFileSync(
            path.join(artifacts, `${language}-latest.json`),
            JSON.stringify(
              {
                directory,
                cases: matrix.length,
                production: production.length,
                withoutSources: withoutSources.length,
                withoutSanitizers: withoutSanitizers.length,
              },
              null,
              2
            )
          )
        })
        it('completes all three scans, preserves the full expected finding count and removes all flows without sources', () => {
          assert.deepStrictEqual(withoutSources, [])
          assert.strictEqual(
            production.length,
            matrix.filter((testCase) => !testCase.clean).length * (language === 'go' ? 2 : 1)
          )
          assert.strictEqual(withoutSanitizers.length, production.length)
        })
        for (const testCase of matrix)
          it(`${testCase.name}: ${testCase.clean ? 'zero false positives' : testCase.sanitizer ? 'exact contextual sanitizer tag' : 'real unmitigated source-to-sink trace'}`, () => {
            const file = filename(language, testCase.name)
            const select = (findings: Finding[]) =>
              findings.filter(
                (finding) =>
                  path.basename(
                    decodeURIComponent(finding.locations[0].physicalLocation.artifactLocation.uri).replace(/\\/g, '/')
                  ) === file
              )
            const matches = select(production)
            const untagged = select(withoutSanitizers)
            if (testCase.clean) {
              assert.deepStrictEqual(matches, [], file)
              assert.deepStrictEqual(untagged, [], file)
              return
            }
            const expectedFindings = language === 'go' ? 2 : 1
            assert.strictEqual(matches.length, expectedFindings, `${file}: ${JSON.stringify(matches)}`)
            assert.strictEqual(untagged.length, expectedFindings, `sanitizer-removal lost ${file}`)
            for (const finding of matches)
              assert.deepStrictEqual(tags(finding), testCase.sanitizer ? [testCase.sanitizer] : [])
            for (const finding of untagged) assert.deepStrictEqual(tags(finding), [])
            for (const finding of [...matches, ...untagged]) {
              assert.strictEqual(finding.sinkInfo.sinkRule, testCase.sink)
              assert.deepStrictEqual(finding.sinkInfo.sinkAttribute, [
                pack.sinks.FuncCallTaintSink.find((sink) => sink.fsig === testCase.sink)!.attribute,
              ])
              assert.ok(finding.locations[0].physicalLocation.region.startLine > 0)
              const steps = finding.codeFlows
                .flatMap((flow) => flow.threadFlows)
                .flatMap((flow) => flow.locations)
                .map((step) => step.location.physicalLocation)
              assert.ok(steps.length >= 2, `${file}: empty source-to-sink trace`)
              assert.ok(steps.every((step) => step.region.startLine > 0 && step.artifactLocation.uri))
              const snippets = steps.map((step) => step.region.snippet?.text || '')
              assert.ok(
                snippets.some((snippet) =>
                  sources[language].some((source) => snippet.includes(source.name.split('.').pop()!))
                ),
                `${file}: source missing from trace: ${snippets.join('\n')}`
              )
              assert.ok(
                snippets.some((snippet) => snippet.includes(testCase.sink!.split('.').pop()!)),
                `${file}: sink missing from trace`
              )
            }
          })
      })
    })
})
