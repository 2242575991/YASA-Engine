import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

type Language = 'go' | 'php'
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
}
type Inventory = {
  sources: { name: string; setup: string; purpose: string; calleeType?: string }[]
  sinks: {
    name: string
    calleeType?: string
    args: string[]
    attribute: string
    call: string
    sanitizerIds?: string[]
  }[]
  sanitizers: {
    name: string
    calleeType?: string
    id: string
    args: string[]
    argNum: number
    expression: string
    ignoredExpression?: string
    prepare?: string
    wrap: string
    sink: string
    context: string
  }[]
}
type Case = {
  name: string
  body: string
  sink?: string
  sanitizer?: string
  clean?: boolean
  source: string
}
type PhysicalLocation = {
  artifactLocation: { uri: string }
  region: { startLine: number; snippet?: { text: string } }
}
type Finding = {
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags?: string
  locations: { physicalLocation: PhysicalLocation }[]
  codeFlows: {
    threadFlows: {
      locations: { location: { physicalLocation: PhysicalLocation } }[]
    }[]
  }[]
}

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr64-validation-artifacts')
const languages: Language[] = ['go', 'php']
const settings = {
  go: { analyzer: 'GoAnalyzer', extension: 'go' },
  php: { analyzer: 'PhpAnalyzer', extension: 'php' },
}

// Complete portable projections of every JSON file in all eight references.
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

const referenceSnapshots: Record<
  string,
  { files: number; identities: number; sha256: string; contentSHA256: string; additions: string[] }
> = {
  baseline: {
    files: 11,
    identities: 1031,
    sha256: 'ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675',
    contentSHA256: '13bdde74de31bdff25bd022557510c25b960db13f4ba7b898da765045f4a289a',
    additions: [],
  },
  PR4: {
    files: 12,
    identities: 1044,
    sha256: 'a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da',
    contentSHA256: '46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a',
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
    contentSHA256: '01e4e262858b7b52d13347f848c51433786bb80e632ae716bd9d6c7f046d7729',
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
    contentSHA256: '6a97d493551c98c000921425b13debd4239068b3bdc5773009c947eb18447d66',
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
    contentSHA256: 'd3b2f8ab297197992d6026d54d1163ff87dad87e3b47cc790e7ce2ba91f564b3',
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
    contentSHA256: 'a8038985655d1f20a02c6c75f361b7ad20cd1a68d5a2c7de390dc514d4b58bbe',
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
  PR55: {
    files: 15,
    identities: 1118,
    sha256: '5885e6e4cbd385262e42411b35433ae163478940a8a2e08b42b055ec82e5a489',
    contentSHA256: '92f5ad7a78574abf0cae7710f798328e2b18411aadd5910d4a43d8aad20ee5fd',
    additions: [
      'callee:go/parser:ParseExprFrom',
      'callee:jakarta.servlet.http.HttpServletRequest:getQueryString',
      'callee:jakarta.servlet.http.HttpServletRequest:getRequestURI',
      'callee:jakarta.servlet.http.HttpServletRequest:getServletPath',
      'callee:java.nio.file.Files:createDirectories',
      'callee:java.nio.file.Files:createDirectory',
      'callee:java.nio.file.Files:newInputStream',
      'callee:java.nio.file.Files:newOutputStream',
      'callee:java.sql.Statement:executeLargeUpdate',
      'callee:javax.naming.Context:lookupLink',
      'callee:net/http:Redirect',
      'callee:net:Listen',
      'callee:org.springframework.http.ResponseEntity.BodyBuilder:body',
      'callee:org.springframework.web.client.RestTemplate:exchange',
      'callee:org.springframework.web.client.RestTemplate:postForObject',
      'callee:org.springframework.web.util.HtmlUtils:htmlEscapeDecimal',
      'callee:org.springframework.web.util.HtmlUtils:htmlEscapeHex',
      'callee:org.unbescape.html.HtmlEscape:escapeHtml5',
      'callee:os:Chown',
      'callee:os:Lchown',
      'callee:os:Lstat',
      'callee:os:Mkdir',
      'callee:os:Readlink',
      'callee:regexp:MatchString',
      'callee:strconv:QuoteRune',
      'callee:strconv:QuoteRuneToASCII',
      'callee:strconv:QuoteToGraphic',
      'sanitizer:QuoteRune',
      'sanitizer:QuoteRuneToASCII',
      'sanitizer:QuoteToGraphic',
      'sanitizer:django.utils.html.json_script',
      'sanitizer:entities.encodeHTML',
      'sanitizer:entities.encodeXML',
      'sanitizer:escapeHtml5',
      'sanitizer:he.escape',
      'sanitizer:htmlEscapeDecimal',
      'sanitizer:htmlEscapeHex',
      'sanitizer:markupsafe.Markup.escape',
      'sanitizer:xml.sax.saxutils.quoteattr',
      'sink:Chown',
      'sink:Lchown',
      'sink:Listen',
      'sink:Lstat',
      'sink:MatchString',
      'sink:Mkdir',
      'sink:ParseExprFrom',
      'sink:Readlink',
      'sink:Redirect',
      'sink:axios.delete',
      'sink:axios.put',
      'sink:body',
      'sink:createDirectories',
      'sink:createDirectory',
      'sink:exchange',
      'sink:executeLargeUpdate',
      'sink:fs.promises.access',
      'sink:fs.promises.copyFile',
      'sink:fs.promises.mkdir',
      'sink:fs.promises.rename',
      'sink:fs.promises.rm',
      'sink:h3.send',
      'sink:httpx.delete',
      'sink:httpx.patch',
      'sink:lookupLink',
      'sink:lxml.etree.parse',
      'sink:newInputStream',
      'sink:newOutputStream',
      'sink:os.rmdir',
      'sink:os.unlink',
      'sink:postForObject',
      'sink:regex.compile',
      'sink:requests.request',
      'sink:shutil.copyfile',
      'sink:starlette.responses.HTMLResponse',
      'sink:undici.fetch',
      'source:args.Peek',
      'source:event.rawPath',
      'source:event.rawQueryString',
      'source:event.requestContext.http.path',
      'source:getQueryString',
      'source:getRequestURI',
      'source:getServletPath',
      'source:header.PeekCookie',
      'source:request.get_body_argument',
      'source:request.get_header',
      'source:request.get_query_argument',
      'source:uri.LastPathSegment',
    ],
  },
  PR61: {
    files: 13,
    identities: 1119,
    sha256: '55be7d5989f230aec353371a2be14fff31a4a914ee43acb93b5ca8d0b50c4c83',
    contentSHA256: '4972ea2d272bdd0f699957613555ed37a9663f1c77243d787da02cbf6e376d8a',
    additions: [
      'callee:*goja.Runtime:RunString',
      'callee:*http.Request:BasicAuth',
      'callee:*http.Request:CookiesNamed',
      'callee:*sqlx.DB:GetContext',
      'callee:*sqlx.DB:SelectContext',
      'callee:\\SQLite3:querySingle',
      'callee:\\Symfony\\Component\\Process\\Process:fromShellCommandline',
      'callee:net/http:PostForm',
      'callee:net/http:ServeFileFS',
      'callee:net/url:PathEscape',
      'callee:net/url:QueryEscape',
      'callee:net:DialTimeout',
      'callee:net:ListenPacket',
      'callee:os:Chtimes',
      'callee:os:CreateTemp',
      'callee:os:MkdirTemp',
      'callee:os:ReadDir',
      'callee:os:Stat',
      'callee:strconv:FormatInt',
      'callee:strconv:Itoa',
      'callee:syscall:Mkfifo',
      'callee:syscall:Mknod',
      'callee:syscall:Rmdir',
      'callee:syscall:Unlink',
      'callee:text/template:JSEscapeString',
      'callee:text/template:JSEscaper',
      'callee:text/template:ParseFiles',
      'callee:text/template:ParseGlob',
      'sanitizer:FormatInt',
      'sanitizer:Itoa',
      'sanitizer:JSEscapeString',
      'sanitizer:JSEscaper',
      'sanitizer:PathEscape',
      'sanitizer:QueryEscape',
      'sanitizer:absint',
      'sanitizer:esc_js',
      'sanitizer:esc_xml',
      'sanitizer:ldap_escape',
      'sanitizer:wp_kses_data',
      'sanitizer:wp_kses_post',
      'sink:Chtimes',
      'sink:CreateTemp',
      'sink:DialTimeout',
      'sink:GetContext',
      'sink:ListenPacket',
      'sink:MkdirTemp',
      'sink:Mkfifo',
      'sink:Mknod',
      'sink:ParseFiles',
      'sink:ParseGlob',
      'sink:PostForm',
      'sink:ReadDir',
      'sink:Rmdir',
      'sink:RunString',
      'sink:SelectContext',
      'sink:ServeFileFS',
      'sink:Stat',
      'sink:Unlink',
      'sink:chroot',
      'sink:db2_exec',
      'sink:file',
      'sink:fromShellCommandline',
      'sink:glob',
      'sink:ldap_add',
      'sink:mail',
      'sink:mysqli_execute_query',
      'sink:odbc_exec',
      'sink:opendir',
      'sink:querySingle',
      'sink:scandir',
      'sink:symlink',
      'sink:wp_add_inline_script',
      'sink:wp_die',
      'sink:wp_redirect',
      'sink:wp_remote_post',
      'sink:xml_parse',
      'source:BasicAuth',
      'source:CookiesNamed',
      'source:apache_request_headers',
      'source:ctx.QueryInt',
      'source:getallheaders',
      'source:metadata.ValueFromIncomingContext',
      'source:os.Environ',
      'source:os.LookupEnv',
      'source:request.decodedPath',
      'source:request.getClientIp',
      'source:request.getHeaderLine',
      'source:wp_get_raw_referer',
    ],
  },
}

const caseInventory: Record<Language, Inventory> = {
  go: {
    sources: [
      {
        name: 'chi.URLParamFromCtx',
        setup: 'input := chi.URLParamFromCtx(context.Background(), "input")',
        purpose: 'Chi route parameter from request context',
      },
      {
        name: 'ctx.QueryBool',
        setup: 'input := fmt.Sprint(ctx.QueryBool("input"))',
        purpose: 'Fiber v2 boolean query input',
      },
      {
        name: 'ctx.ParamsInt',
        setup: 'input := fmt.Sprint(ctx.ParamsInt("input"))',
        purpose: 'Fiber v2 integer route parameter',
      },
      {
        name: 'ctx.Hostname',
        setup: 'input := ctx.Hostname()',
        purpose: 'Fiber v2 request host; proxy trust remains application policy',
      },
      {
        name: 'EscapedPath',
        setup: 'input := target.EscapedPath()',
        purpose: 'Escaped HTTP URL path; escaping does not establish path authorization',
        calleeType: '*url.URL',
      },
      {
        name: 'peer.FromContext',
        setup: 'input := fmt.Sprint(peer.FromContext(context.Background()))',
        purpose: 'gRPC peer transport address',
      },
    ],
    sinks: [
      {
        name: 'OpenRoot',
        calleeType: 'os',
        args: ['0'],
        attribute: 'GoFilesystemRoot',
        call: 'os.OpenRoot({{value}})',
      },
      {
        name: 'OpenInRoot',
        calleeType: 'os',
        args: ['0'],
        attribute: 'GoFilesystemRoot',
        call: 'os.OpenInRoot({{value}}, "fixed")',
      },
      {
        name: 'Walk',
        calleeType: 'path/filepath',
        args: ['0'],
        attribute: 'GoPathTraversal',
        call: 'filepath.Walk({{value}}, nil)',
      },
      {
        name: 'WalkDir',
        calleeType: 'path/filepath',
        args: ['0'],
        attribute: 'GoPathTraversal',
        call: 'filepath.WalkDir({{value}}, nil)',
      },
      {
        name: 'Glob',
        calleeType: 'path/filepath',
        args: ['0'],
        attribute: 'GoPathTraversal',
        call: 'filepath.Glob({{value}})',
      },
      {
        name: 'NamedExecContext',
        calleeType: '*sqlx.DB',
        args: ['1'],
        attribute: 'GoSqlInjection',
        call: 'db.NamedExecContext(context.Background(), {{value}}, nil)',
        sanitizerIds: ['ext9.go.unsigned-decimal', 'ext9.go.boolean-literal', 'ext9.go.hex-text', 'ext9.go.float-text'],
      },
      {
        name: 'QueryxContext',
        calleeType: '*sqlx.DB',
        args: ['1'],
        attribute: 'GoSqlInjection',
        call: 'db.QueryxContext(context.Background(), {{value}})',
        sanitizerIds: ['ext9.go.unsigned-decimal', 'ext9.go.boolean-literal', 'ext9.go.hex-text', 'ext9.go.float-text'],
      },
      {
        name: 'QueryRowxContext',
        calleeType: '*sqlx.DB',
        args: ['1'],
        attribute: 'GoSqlInjection',
        call: 'db.QueryRowxContext(context.Background(), {{value}})',
        sanitizerIds: ['ext9.go.unsigned-decimal', 'ext9.go.boolean-literal', 'ext9.go.hex-text', 'ext9.go.float-text'],
      },
      {
        name: 'SearchWithPaging',
        calleeType: '*ldap.Conn',
        args: ['0'],
        attribute: 'GoLDAPFilter',
        call: 'directory.SearchWithPaging(&ldap.SearchRequest{Filter: {{value}}}, 100)',
        sanitizerIds: ['ext9.go.ldap-filter'],
      },
      {
        name: 'NewAddRequest',
        calleeType: 'github.com/go-ldap/ldap/v3',
        args: ['0'],
        attribute: 'GoLDAPDistinguishedName',
        call: 'ldap.NewAddRequest({{value}}, nil)',
        sanitizerIds: ['ext9.go.ldap-dn'],
      },
      {
        name: 'NewModifyRequest',
        calleeType: 'github.com/go-ldap/ldap/v3',
        args: ['0'],
        attribute: 'GoLDAPDistinguishedName',
        call: 'ldap.NewModifyRequest({{value}}, nil)',
        sanitizerIds: ['ext9.go.ldap-dn'],
      },
      {
        name: 'RunScript',
        calleeType: '*goja.Runtime',
        args: ['1'],
        attribute: 'GoJavaScriptValue',
        call: 'runtime.RunScript("ext9.js", {{value}})',
      },
      {
        name: 'SendFile',
        calleeType: '*fiber.Ctx',
        args: ['0'],
        attribute: 'GoPathTraversal',
        call: 'ctx.SendFile({{value}})',
      },
      {
        name: 'FileFS',
        calleeType: 'echo.Context',
        args: ['0'],
        attribute: 'GoPathTraversal',
        call: 'echoCtx.FileFS({{value}}, nil)',
      },
      {
        name: 'OpenReader',
        calleeType: 'archive/zip',
        args: ['0'],
        attribute: 'GoArchivePath',
        call: 'zip.OpenReader({{value}})',
      },
      {
        name: 'ResolveTCPAddr',
        calleeType: 'net',
        args: ['1'],
        attribute: 'GoNetworkAddress',
        call: 'net.ResolveTCPAddr("tcp", {{value}})',
      },
      {
        name: 'ResolveUDPAddr',
        calleeType: 'net',
        args: ['1'],
        attribute: 'GoNetworkAddress',
        call: 'net.ResolveUDPAddr("udp", {{value}})',
      },
      {
        name: 'NewFileTransport',
        calleeType: 'net/http',
        args: ['0'],
        attribute: 'GoFilesystemRoot',
        call: 'http.NewFileTransport(http.Dir({{value}}))',
      },
    ],
    sanitizers: [
      {
        name: 'FormatUint',
        calleeType: 'strconv',
        id: 'ext9.go.unsigned-decimal',
        args: ['0'],
        argNum: 2,
        expression: 'strconv.FormatUint(number, 10)',
        wrap: '"SELECT * FROM records WHERE id = " + {{value}}',
        sink: 'NamedExecContext',
        context: 'Complete unsigned decimal SQL literal; radix is fixed to 10 in the fixture',
        prepare: 'number, _ := strconv.ParseUint(input, 10, 64)',
      },
      {
        name: 'FormatBool',
        calleeType: 'strconv',
        id: 'ext9.go.boolean-literal',
        args: ['0'],
        argNum: 1,
        expression: 'strconv.FormatBool(flag)',
        wrap: '"SELECT * FROM records WHERE enabled = " + {{value}}',
        sink: 'QueryxContext',
        context: 'Complete SQL boolean literal for a dialect accepting true and false',
        prepare: 'flag, _ := strconv.ParseBool(input)',
      },
      {
        name: 'EncodeToString',
        calleeType: 'encoding/hex',
        id: 'ext9.go.hex-text',
        args: ['0'],
        argNum: 1,
        expression: 'hex.EncodeToString([]byte({{value}}))',
        wrap: '"SELECT * FROM records WHERE token = \'" + {{value}} + "\'"',
        sink: 'QueryRowxContext',
        context: 'Hexadecimal ASCII content within a fixed single-quoted SQL string; transforms the represented data',
      },
      {
        name: 'EscapeFilter',
        calleeType: 'github.com/go-ldap/ldap/v3',
        id: 'ext9.go.ldap-filter',
        args: ['0'],
        argNum: 1,
        expression: 'ldap.EscapeFilter({{value}})',
        wrap: '"(uid=" + {{value}} + ")"',
        sink: 'SearchWithPaging',
        context: 'One RFC4515 LDAP assertion value; never a whole filter',
      },
      {
        name: 'EscapeDN',
        calleeType: 'github.com/go-ldap/ldap/v3',
        id: 'ext9.go.ldap-dn',
        args: ['0'],
        argNum: 1,
        expression: 'ldap.EscapeDN({{value}})',
        wrap: '"cn=" + {{value}} + ",dc=example,dc=invalid"',
        sink: 'NewAddRequest',
        context: 'One RFC4514 LDAP distinguished-name attribute value; never a whole DN',
      },
      {
        name: 'FormatFloat',
        calleeType: 'strconv',
        id: 'ext9.go.float-text',
        args: ['0'],
        argNum: 4,
        expression: "strconv.FormatFloat(number, 'g', -1, 64)",
        wrap: '"SELECT * FROM records WHERE token = \'" + {{value}} + "\'"',
        sink: 'QueryRowxContext',
        context:
          'Formatted floating-point ASCII content in a fixed single-quoted SQL string; not an unquoted SQL number',
        prepare: 'number, _ := strconv.ParseFloat(input, 64)',
      },
    ],
  },
  php: {
    sources: [
      {
        name: 'request.getQueryParams',
        setup: '$input = $request->getQueryParams()["input"];',
        purpose: 'PSR-7 / Slim query parameter',
      },
      {
        name: 'request.getCookieParams',
        setup: '$input = $request->getCookieParams()["input"];',
        purpose: 'PSR-7 / Laminas Diactoros cookie parameter',
      },
      {
        name: 'request.getServerParams',
        setup: '$input = $request->getServerParams()["HTTP_USER_AGENT"];',
        purpose: 'PSR-7 request-derived server header',
      },
      {
        name: 'request.getRawBody',
        setup: '$input = $request->getRawBody();',
        purpose: 'Yii2 raw request body',
      },
      {
        name: 'request.getJsonVar',
        setup: '$input = $request->getJsonVar("input");',
        purpose: 'CodeIgniter 4 JSON request field',
      },
      {
        name: 'request.getAttribute',
        setup: '$input = $request->getAttribute("input");',
        purpose: 'PSR-7 route or middleware request attribute',
      },
    ],
    sinks: [
      {
        name: 'fetchAllAssociative',
        calleeType: '\\Doctrine\\DBAL\\Connection',
        args: ['0'],
        attribute: 'PhpSqlInjection',
        call: '$db->fetchAllAssociative({{value}});',
        sanitizerIds: ['ext9.php.hex-bytes', 'ext9.php.hex-integer'],
      },
      {
        name: 'fetchOne',
        calleeType: '\\Doctrine\\DBAL\\Connection',
        args: ['0'],
        attribute: 'PhpSqlInjection',
        call: '$db->fetchOne({{value}});',
        sanitizerIds: ['ext9.php.hex-bytes', 'ext9.php.hex-integer'],
      },
      {
        name: 'fetchFirstColumn',
        calleeType: '\\Doctrine\\DBAL\\Connection',
        args: ['0'],
        attribute: 'PhpSqlInjection',
        call: '$db->fetchFirstColumn({{value}});',
        sanitizerIds: ['ext9.php.hex-bytes', 'ext9.php.hex-integer'],
      },
      {
        name: 'setSql',
        calleeType: '\\yii\\db\\Command',
        args: ['0'],
        attribute: 'PhpSqlInjection',
        call: '$command->setSql({{value}});',
        sanitizerIds: ['ext9.php.hex-bytes', 'ext9.php.hex-integer'],
      },
      {
        name: 'simpleQuery',
        calleeType: '\\CodeIgniter\\Database\\BaseConnection',
        args: ['0'],
        attribute: 'PhpSqlInjection',
        call: '$connection->simpleQuery({{value}});',
        sanitizerIds: ['ext9.php.hex-bytes', 'ext9.php.hex-integer'],
      },
      {
        name: 'createQuery',
        calleeType: '\\Doctrine\\ORM\\EntityManager',
        args: ['0'],
        attribute: 'PhpDQLInjection',
        call: '$manager->createQuery({{value}});',
      },
      {
        name: 'appendScript',
        calleeType: '\\Laminas\\View\\Helper\\InlineScript',
        args: ['0'],
        attribute: 'PhpJavaScriptString',
        call: '$script->appendScript({{value}});',
        sanitizerIds: ['ext9.php.js-string'],
      },
      {
        name: 'create',
        calleeType: '\\Drupal\\Core\\Render\\Markup',
        args: ['0'],
        attribute: 'PhpHTMLBody',
        call: '\\Drupal\\Core\\Render\\Markup::create({{value}});',
        sanitizerIds: ['ext9.php.cake-html', 'ext9.php.ci-html'],
      },
      {
        name: 'appendBody',
        calleeType: '\\Magento\\Framework\\App\\Response\\Http',
        args: ['0'],
        attribute: 'PhpHTMLAttribute',
        call: '$response->appendBody({{value}});',
        sanitizerIds: ['ext9.php.html-attribute'],
      },
      {
        name: 'touch',
        args: ['0'],
        attribute: 'PhpPathTraversal',
        call: 'touch({{value}});',
      },
      {
        name: 'lstat',
        args: ['0'],
        attribute: 'PhpPathTraversal',
        call: 'lstat({{value}});',
      },
      {
        name: 'socket_connect',
        args: ['1'],
        attribute: 'PhpSSRF',
        call: 'socket_connect(null, {{value}}, 443);',
      },
      {
        name: 'socket_bind',
        args: ['1'],
        attribute: 'PhpNetworkBinding',
        call: 'socket_bind(null, {{value}}, 8080);',
      },
      {
        name: 'stream_socket_client',
        args: ['0'],
        attribute: 'PhpSSRF',
        call: 'stream_socket_client({{value}});',
      },
      {
        name: 'addFile',
        calleeType: '\\ZipArchive',
        args: ['0'],
        attribute: 'PhpArchivePath',
        call: '$zip->addFile({{value}}, "fixed-entry");',
      },
      {
        name: 'extractTo',
        calleeType: '\\ZipArchive',
        args: ['0'],
        attribute: 'PhpArchiveDestination',
        call: '$zip->extractTo({{value}});',
      },
      {
        name: 'loadHTML',
        calleeType: '\\DOMDocument',
        args: ['0'],
        attribute: 'PhpHTMLMarkup',
        call: '$dom->loadHTML({{value}});',
      },
      {
        name: 'loadHTMLFile',
        calleeType: '\\DOMDocument',
        args: ['0'],
        attribute: 'PhpPathTraversal',
        call: '$dom->loadHTMLFile({{value}});',
      },
    ],
    sanitizers: [
      {
        name: 'h',
        id: 'ext9.php.cake-html',
        args: ['0'],
        argNum: 1,
        expression: 'h({{value}})',
        wrap: '"<p>" . {{value}} . "</p>"',
        sink: 'create',
        context: 'CakePHP default HTML text escaping, matching the response encoding',
      },
      {
        name: 'esc',
        id: 'ext9.php.ci-html',
        args: ['0'],
        argNum: 1,
        expression: 'esc({{value}})',
        wrap: '"<p>" . {{value}} . "</p>"',
        sink: 'create',
        context: 'CodeIgniter 4 default html context; explicit other contexts are excluded',
      },
      {
        name: 'escapeHtmlAttr',
        calleeType: '\\Laminas\\Escaper\\Escaper',
        id: 'ext9.php.html-attribute',
        args: ['0'],
        argNum: 1,
        expression: '$escaper->escapeHtmlAttr({{value}})',
        wrap: '"<span title=\'" . {{value}} . "\'>fixed</span>"',
        sink: 'appendBody',
        context: 'One fixed ordinary HTML attribute value; does not validate URL or event-handler semantics',
      },
      {
        name: 'escapeJs',
        calleeType: '\\Laminas\\Escaper\\Escaper',
        id: 'ext9.php.js-string',
        args: ['0'],
        argNum: 1,
        expression: '$escaper->escapeJs({{value}})',
        wrap: '"var label = \'" . {{value}} . "\';"',
        sink: 'appendScript',
        context: 'Content of a fixed single-quoted JavaScript string in an HTML script element',
      },
      {
        name: 'bin2hex',
        id: 'ext9.php.hex-bytes',
        args: ['0'],
        argNum: 1,
        expression: 'bin2hex({{value}})',
        wrap: '"SELECT * FROM records WHERE token = \'" . {{value}} . "\'"',
        sink: 'fetchOne',
        context: 'Hexadecimal ASCII bytes within a fixed single-quoted SQL string; data is transformed',
      },
      {
        name: 'dechex',
        id: 'ext9.php.hex-integer',
        args: ['0'],
        argNum: 1,
        expression: 'dechex({{value}})',
        wrap: '"SELECT * FROM records WHERE token = \'" . {{value}} . "\'"',
        sink: 'fetchFirstColumn',
        context: 'Unsigned hexadecimal integer text within a fixed single-quoted SQL string; not a decimal SQL number',
      },
    ],
  },
}

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${language}_extended_ext9.json`)
}

function readPacks(file: string): Pack[] {
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))
  return Array.isArray(parsed) ? parsed : [parsed]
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

// Deliberately independent projections. Language, checker, scope, attribute,
// argument position and receiver spelling cannot hide a kind/fsig collision.
function identities(kind: Kind, rule: Rule): string[] {
  return [
    ...(rule.fsig ? [`${kind}:${rule.fsig}`] : []),
    ...(rule.calleeType && rule.fsig ? [`callee:${rule.calleeType}:${rule.fsig}`] : []),
    ...(kind === 'source' && rule.path ? [`source:${rule.path}`] : []),
  ]
}

function assertUnique(all: { kind: Kind; rule: Rule }[], historical = new Set<string>()): Set<string> {
  const seen = new Set<string>()
  for (const { kind, rule } of all) {
    const keys = identities(kind, rule)
    assert.ok(keys.length, 'rule has no auditable identity')
    for (const key of keys) {
      assert.ok(!historical.has(key), `historical duplicate: ${key}`)
      assert.ok(!seen.has(key), `batch self-duplicate: ${key}`)
      seen.add(key)
    }
  }
  return seen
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
            .map((file) => `${path.basename(file.name)}:${createHash('sha256').update(file.text).digest('hex')}`)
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
    inspect(
      label,
      fs
        .readdirSync(directory)
        .filter((name) => name.endsWith('.json') && (label !== 'checkout' || !additions.has(name)))
        .sort()
        .map((name) => ({ name, text: fs.readFileSync(path.join(directory, name), 'utf8') }))
    )
  }
  if (readLive) {
    inspectDirectory('checkout', path.join(root, 'resource/example-rule-config'))
    for (const [label, directory] of [
      ['baseline', 'worktrees/baseline'],
      ['PR29', 'worktrees-wave12/pr29'],
      ['PR36', 'worktrees-wave14/pr36'],
      ['PR43', 'worktrees-wave16/pr43'],
      ['PR51', 'worktrees-wave18/pr51'],
      ['PR55', 'worktrees-wave19/pr55'],
      ['PR61', 'worktrees-wave20/pr61'],
    ]) {
      const override = process.env[`YASA_${label.toUpperCase()}_ROOT`]
      inspectDirectory(
        label,
        path.join(override || path.resolve(root, '../..', directory), 'resource/example-rule-config'),
        !!override
      )
    }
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
                maxBuffer: 8 * 1024 * 1024,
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
        contentSHA256: snapshot.contentSHA256,
      })
  }
  return { prior, audit, available }
}

function render(template: string, value: string): string {
  return template.replace(/\{\{value\}\}/g, () => value)
}

function sinkCall(language: Language, name: string, value: string): string {
  const sink = caseInventory[language].sinks.find((candidate) => candidate.name === name)
  assert.ok(sink, `unknown sink ${name}`)
  return render(sink!.call, value)
}

function cases(language: Language): Case[] {
  const inventory = caseInventory[language]
  const primary = inventory.sources[0]
  const input = language === 'go' ? 'input' : '$input'
  const primarySink = language === 'go' ? 'OpenRoot' : 'touch'
  const clean = '"fixed"'
  const matrix: Case[] = [
    ...inventory.sources.map((source, index) => ({
      name: `source_${index}`,
      body: `${source.setup}\n${sinkCall(language, primarySink, input)}`,
      sink: primarySink,
      source: source.name,
    })),
    ...inventory.sinks.map((sink, index) => ({
      name: `sink_${index}`,
      body: `${primary.setup}\n${sinkCall(language, sink.name, input)}`,
      sink: sink.name,
      source: primary.name,
    })),
    ...inventory.sanitizers.flatMap((sanitizer, index) => {
      const prefix = `${primary.setup}\n${sanitizer.prepare || ''}`
      const expression = render(sanitizer.expression, input)
      return [
        {
          name: `sanitized_${index}`,
          body: `${prefix}\n${sinkCall(language, sanitizer.sink, render(sanitizer.wrap, expression))}`,
          sink: sanitizer.sink,
          sanitizer: sanitizer.id,
          source: primary.name,
        },
        {
          name: `wrong_context_${index}`,
          body: `${prefix}\n${sinkCall(language, primarySink, expression)}`,
          sink: primarySink,
          source: primary.name,
        },
        {
          name: `ignored_return_${index}`,
          body: `${prefix}\n${sanitizer.ignoredExpression || expression}${language === 'php' ? ';' : ''}\n${sinkCall(language, sanitizer.sink, input)}`,
          sink: sanitizer.sink,
          source: primary.name,
        },
      ]
    }),
    ...inventory.sinks.map((sink, index) => ({
      name: `constant_${index}`,
      body: `${primary.setup}\n${sinkCall(language, sink.name, clean)}`,
      clean: true,
      source: primary.name,
    })),
    {
      name: 'reassigned_constant',
      body: `${primary.setup}\n${input} = ${clean}${language === 'php' ? ';' : ''}\n${sinkCall(language, primarySink, input)}`,
      clean: true,
      source: primary.name,
    },
  ]
  if (language === 'go') {
    matrix.push(
      {
        name: 'bound_parameter',
        body: `${primary.setup}\ndb.QueryxContext(context.Background(), "SELECT * FROM records WHERE name = ?", input)`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'named_bound_parameter',
        body: `${primary.setup}\ndb.NamedExecContext(context.Background(), "SELECT * FROM records WHERE name = :name", map[string]interface{}{"name": input})`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'confined_relative_name',
        body: `${primary.setup}\nos.OpenInRoot("fixed-root", input)`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'script_display_name',
        body: `${primary.setup}\nruntime.RunScript(input, "var fixed = 1;")`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'file_transport_constant',
        body: `${primary.setup}\nhttp.NewFileTransport(http.Dir("fixed"))`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'ldap_dn_at_filter',
        body: `${primary.setup}\n${sinkCall(language, 'SearchWithPaging', 'ldap.EscapeDN(input)')}`,
        sink: 'SearchWithPaging',
        source: primary.name,
      },
      {
        name: 'ldap_filter_at_dn',
        body: `${primary.setup}\n${sinkCall(language, 'NewAddRequest', 'ldap.EscapeFilter(input)')}`,
        sink: 'NewAddRequest',
        source: primary.name,
      }
    )
  } else {
    matrix.push(
      {
        name: 'bound_parameter',
        body: `${primary.setup}\n$db->fetchOne("SELECT * FROM records WHERE name = ?", [$input]);`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'archive_entry_name',
        body: `${primary.setup}\n$zip->addFile("fixed-file", $input);`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'socket_port',
        body: `${primary.setup}\nsocket_connect(null, "127.0.0.1", $input);`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'html_options',
        body: `${primary.setup}\n$dom->loadHTML("<p>fixed</p>", $input);`,
        clean: true,
        source: primary.name,
      },
      {
        name: 'ci_explicit_js',
        body: `${primary.setup}\n${sinkCall(language, 'create', 'esc($input, "js")')}`,
        sink: 'create',
        source: primary.name,
      },
      {
        name: 'html_at_script',
        body: `${primary.setup}\n${sinkCall(language, 'appendScript', 'h($input)')}`,
        sink: 'appendScript',
        source: primary.name,
      },
      {
        name: 'js_at_attribute',
        body: `${primary.setup}\n${sinkCall(language, 'appendBody', '$escaper->escapeJs($input)')}`,
        sink: 'appendBody',
        source: primary.name,
      }
    )
  }
  return matrix
}

function fixture(language: Language, name: string, body: string): string {
  if (language === 'go') {
    const receivers: Record<string, string> = {
      ctx: '*fiber.Ctx',
      target: '*url.URL',
      db: '*sqlx.DB',
      directory: '*ldap.Conn',
      runtime: '*goja.Runtime',
      echoCtx: 'echo.Context',
    }
    const declarations = Object.entries(receivers)
      .filter(([name]) => new RegExp(`(^|[^A-Za-z0-9_])${name}([^A-Za-z0-9_]|$)`).test(body))
      .map(([name, type]) => `var ${name} ${type}`)
      .join('\n')
    const imports: Record<string, string> = {
      chi: 'github.com/go-chi/chi/v5',
      fiber: 'github.com/gofiber/fiber/v2',
      sqlx: 'github.com/jmoiron/sqlx',
      ldap: 'github.com/go-ldap/ldap/v3',
      goja: 'github.com/dop251/goja',
      echo: 'github.com/labstack/echo/v4',
      peer: 'google.golang.org/grpc/peer',
      context: 'context',
      fmt: 'fmt',
      os: 'os',
      url: 'net/url',
      filepath: 'path/filepath',
      zip: 'archive/zip',
      net: 'net',
      http: 'net/http',
      strconv: 'strconv',
      hex: 'encoding/hex',
      json: 'encoding/json',
    }
    const used = Object.entries(imports)
      .filter(([alias]) => new RegExp(`(^|[^A-Za-z0-9_])${alias}[.]`).test(`${declarations}\n${body}`))
      .map(([alias, module]) => alias + ' "' + module + '"')
    return `package main\nimport (${used.join('; ')})\nfunc ${name}() {\n${declarations}\n${body}\n}\n`
  }
  // Real SOA discovery reaches these service methods. The unused tainted
  // parameter never flows into fresh local request objects or sink arguments.
  // These are inert parser fixtures; framework constructors are never executed.
  const request = body.includes('getRawBody')
    ? '\\yii\\web\\Request'
    : body.includes('getJsonVar')
      ? '\\CodeIgniter\\HTTP\\IncomingRequest'
      : body.includes('getCookieParams')
        ? '\\Laminas\\Diactoros\\ServerRequest'
        : '\\Slim\\Psr7\\Request'
  const receivers: Record<string, string> = {
    db: '\\Doctrine\\DBAL\\Connection',
    command: '\\yii\\db\\Command',
    connection: '\\CodeIgniter\\Database\\BaseConnection',
    manager: '\\Doctrine\\ORM\\EntityManager',
    script: '\\Laminas\\View\\Helper\\InlineScript',
    response: '\\Magento\\Framework\\App\\Response\\Http',
    zip: '\\ZipArchive',
    dom: '\\DOMDocument',
  }
  const declarations = Object.entries(receivers)
    .filter(([name]) => body.includes(`$${name}->`))
    .map(([name, type]) => `$${name} = new ${type}();`)
    .join('\n')
  return `<?php\nclass ${name}Service {\npublic function run($unused) {\n$request = new ${request}();\n$escaper = new \\Laminas\\Escaper\\Escaper("utf-8");\n${declarations}\n${body}\n}\n}\n`
}

function tags(finding: Finding): string[] {
  const tags = finding.matchedSanitizerTags ? JSON.parse(finding.matchedSanitizerTags) : []
  for (const tag of tags) {
    assert.strictEqual(tag.sanitizerType, 'FunctionCallSanitizer')
    assert.strictEqual(tag.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
    assert.ok(tag.beginLine > 0 && tag.codeSnippet, 'sanitizer lacks a real location')
  }
  return tags.map((tag: { id: string }) => tag.id).sort()
}

// Fixtures are parsed as inert text and are never run. Every finding below is
// emitted by a separate production CLI process using the real language parser.
// Missing dependencies, parser failures and dropped entrypoints fail the suite.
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
      checkerIds: [`taint_flow_${language}_input`, 'sanitizer'],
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
    'SELF_COLLECT',
    '--report',
    output,
    '--intermediate-dir',
    path.join(output, 'intermediate'),
    project,
  ]
  if (language === 'go') {
    const sdk = process.env.YASA_UAST4GO || process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
    assert.ok(
      fs.existsSync(sdk),
      'missing real uast4go: set YASA_UAST4GO or YASA_UAST_SDK_PATH; use WSL for Linux releases'
    )
    args.push('--uastSDKPath', sdk)
  }
  const started = Date.now()
  const result = spawnSync(process.execPath, args, {
    cwd: output,
    encoding: 'utf8',
    timeout: 240000,
    maxBuffer: 24 * 1024 * 1024,
    env: { ...process.env, NODE_OPTIONS: '--max-old-space-size=4096' },
  })
  const transcript = `${result.stdout || ''}\n${result.stderr || ''}`
  fs.writeFileSync(path.join(output, 'cli.log'), transcript)
  fs.writeFileSync(
    path.join(output, 'command.json'),
    JSON.stringify({ executable: process.execPath, args, elapsedMs: Date.now() - started }, null, 2)
  )
  assert.ifError(result.error)
  assert.strictEqual(result.status, 0, transcript.slice(-14000))
  assert.ok(
    !/Error occurred|failed to parse|unmatched.*entrypoint|entrypoints?.*unmatched|EntryPoints are not found/i.test(
      transcript
    ),
    transcript.slice(-14000)
  )
  const summaries = fs
    .readFileSync(path.join(output, 'yasa-diagnostics-log.txt'), 'utf8')
    .trim()
    .split(/\r?\n/)
    .map((line) => JSON.parse(line))
    .filter((entry) => entry.log_key === 'scan_summary')
  assert.strictEqual(summaries.length, 1, 'missing completed scan summary')
  const summary = JSON.parse(summaries[0].string3)
  assert.strictEqual(summary.entryPointCount, expectedEntries, 'CLI dropped fixture entrypoints')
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

describe('Extended Go/PHP RuleConfigs batch 9', function () {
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

  it('contains exactly 60 unique rules and 100 new projections, 30 rules per language', () => {
    const all = languages.flatMap((language) => {
      const rules = entries(readPacks(packPath(language))[0])
      assert.strictEqual(rules.length, 30)
      return rules
    })
    assert.strictEqual(all.length, 60)
    assert.strictEqual(assertUnique(all, inventory.prior).size, 100)
  })

  it('audits all eight live references plus a complete portable historical snapshot', () => {
    const portable = referenceInventory(false)
    assert.strictEqual(portable.prior.size, 1509)
    assert.strictEqual(digest(portable.prior), 'afe74190a32b328ea4ef2056b07e7c2dc4f7ac16ab6091a0c2965493932eef3f')
    assert.strictEqual(portable.audit.length, 8)
    assert.ok(portable.audit.every((row) => row.mode === 'snapshot'))
    assert.strictEqual(
      portable.audit.reduce((total, row) => total + row.files, 0),
      110
    )
    for (const key of portable.prior) assert.ok(inventory.prior.has(key), `lost portable identity: ${key}`)
    assertUnique(
      languages.flatMap((language) => entries(readPacks(packPath(language))[0])),
      portable.prior
    )
    if (process.env.YASA_REQUIRE_ALL_REFERENCES === '1')
      for (const label of Object.keys(referenceSnapshots))
        assert.ok(inventory.available.has(label), `missing live ${label}`)
  })

  it('rejects changed receiver, cross-kind callee and source-path projection collisions', () => {
    assert.throws(
      () =>
        assertUnique([
          { kind: 'sink', rule: { fsig: 'same', calleeType: 'one' } },
          { kind: 'sink', rule: { fsig: 'same', calleeType: 'two' } },
        ]),
      /self-duplicate: sink:same/
    )
    assert.throws(
      () =>
        assertUnique([
          { kind: 'source', rule: { fsig: 'same', calleeType: 'one' } },
          { kind: 'sanitizer', rule: { fsig: 'same', calleeType: 'one' } },
        ]),
      /self-duplicate: callee:one:same/
    )
    assert.throws(
      () => assertUnique([{ kind: 'source', rule: { path: 'req.value' } }], new Set(['source:req.value'])),
      /historical duplicate: source:req.value/
    )
    assert.throws(
      () => assertUnique([{ kind: 'sink', rule: { fsig: 'same', calleeType: 'new' } }], new Set(['sink:same'])),
      /historical duplicate: sink:same/
    )
  })

  for (const language of languages)
    describe(language, () => {
      const packs = readPacks(packPath(language))
      const pack = packs[0]
      const all = entries(pack)
      const expected = caseInventory[language]
      before(() => {
        Config.ruleConfigFile = packPath(language)
        Rules.initRules()
        Rules.setPreprocessReady(true)
        SanitizerChecker.sanitizerMap = undefined
        SanitizerChecker.matchSanitizerResultMap.clear()
      })

      it('uses the exact language checker contract: 6 sources / 18 sinks / 6 contextual return sanitizers', () => {
        assert.strictEqual(packs.length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, [`taint_flow_${language}_input`])
        assert.deepStrictEqual(Object.keys(pack.sources), ['FuncCallReturnValueTaintSource'])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.ok(Array.isArray(pack.sanitizers))
        assert.deepStrictEqual(
          (['source', 'sink', 'sanitizer'] as Kind[]).map((kind) => all.filter((entry) => entry.kind === kind).length),
          [6, 18, 6]
        )
        assert.deepStrictEqual(
          pack.sources.FuncCallReturnValueTaintSource.map((rule) => [rule.fsig, rule.calleeType]),
          expected.sources.map((rule) => [rule.name, rule.calleeType])
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink.map((rule) => [
            rule.fsig,
            rule.calleeType,
            rule.args,
            rule.attribute,
            rule.sanitizerIds,
          ]),
          expected.sinks.map((rule) => [rule.name, rule.calleeType, rule.args, rule.attribute, rule.sanitizerIds])
        )
        assert.deepStrictEqual(
          (pack.sanitizers as Rule[]).map((rule) => [rule.fsig, rule.calleeType, rule.id, rule.args, rule.argNum]),
          expected.sanitizers.map((rule) => [rule.name, rule.calleeType, rule.id, rule.args, rule.argNum])
        )
      })

      for (const { kind, rule } of all) {
        const id = identities(kind, rule)[0]
        it(`validates the supported schema of ${id}`, () => {
          const keys =
            kind === 'source'
              ? ['fsig', 'scopeFile', 'scopeFunc']
              : kind === 'sink'
                ? ['fsig', 'args', 'attribute']
                : ['id', 'sanitizerType', 'sanitizerScenario', 'fsig', 'args', 'argNum']
          if (rule.calleeType) keys.push('calleeType')
          if (rule.sanitizerIds) keys.push('sanitizerIds')
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.ok(typeof rule.fsig === 'string' && rule.fsig.length)
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(rule.args?.length && rule.args.every((arg) => typeof arg === 'string' && /^(\d+|\*)$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
          }
          if (kind === 'sink') {
            assert.ok(rule.attribute?.startsWith(language === 'go' ? 'Go' : 'Php'))
            for (const sanitizer of rule.sanitizerIds || [])
              assert.strictEqual(
                (pack.sanitizers as Rule[]).filter((candidate) => candidate.id === sanitizer).length,
                1
              )
          }
          if (kind === 'sanitizer') {
            assert.ok(rule.id?.startsWith(`ext9.${language}.`))
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
            assert.ok(Number.isInteger(rule.argNum) && rule.argNum! > 0)
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(pack.sinks.FuncCallTaintSink.some((sink) => sink.sanitizerIds?.includes(rule.id!)))
          }
        })
        it(`has no eight-reference historical collision for ${id}`, () => {
          for (const key of identities(kind, rule)) assert.ok(!inventory.prior.has(key), `historical duplicate: ${key}`)
        })
        it(`loads ${id} unchanged through the production loader`, () => {
          const checker = new Checker(undefined, `taint_flow_${language}_input`)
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
          if (language === 'go') fs.writeFileSync(path.join(project, 'go.mod'), 'module example.test/ext9\n\ngo 1.24\n')
          for (const testCase of matrix)
            fs.writeFileSync(
              path.join(project, `${testCase.name}.${settings[language].extension}`),
              fixture(language, testCase.name, testCase.body)
            )
          if (language === 'go')
            fs.writeFileSync(
              path.join(project, 'main.go'),
              `package main\nfunc main() {\n${matrix.map((testCase) => `${testCase.name}()`).join('\n')}\n}\n`
            )
          const configured = readPacks(packPath(language))
          // This base independently registers Go main through its main and
          // callgraph collectors. Both executions must report every positive.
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
                cleanControls: matrix.filter((testCase) => testCase.clean).length,
                expectedEntries,
                production: production.length,
                withoutSources: withoutSources.length,
                withoutSanitizers: withoutSanitizers.length,
              },
              null,
              2
            )
          )
        })

        it('completes three real scans with exact findings and no flows after source removal', () => {
          assert.deepStrictEqual(withoutSources, [])
          assert.strictEqual(
            production.length,
            matrix.filter((testCase) => !testCase.clean).length * (language === 'go' ? 2 : 1)
          )
          assert.strictEqual(withoutSanitizers.length, production.length)
        })

        for (const testCase of matrix)
          it(`${testCase.name}: ${testCase.clean ? 'zero false positives' : testCase.sanitizer ? 'exact contextual return tag' : 'real unmitigated source-to-sink trace'}`, () => {
            const file = `${testCase.name}.${settings[language].extension}`
            const select = (findings: Finding[]) =>
              findings.filter(
                (finding) =>
                  path.basename(
                    decodeURIComponent(finding.locations[0].physicalLocation.artifactLocation.uri).replace(/\\/g, '/')
                  ) === file
              )
            const matches = select(production)
            const untagged = select(withoutSanitizers)
            assert.deepStrictEqual(select(withoutSources), [])
            if (testCase.clean) {
              assert.deepStrictEqual(matches, [], file)
              assert.deepStrictEqual(untagged, [], file)
              return
            }
            const count = language === 'go' ? 2 : 1
            assert.strictEqual(matches.length, count, `${file}: ${JSON.stringify(matches)}`)
            assert.strictEqual(untagged.length, count, `sanitizer-removal lost ${file}`)
            for (const finding of matches)
              assert.deepStrictEqual(tags(finding), testCase.sanitizer ? [testCase.sanitizer] : [])
            for (const finding of untagged) assert.deepStrictEqual(tags(finding), [])
            for (const finding of [...matches, ...untagged]) {
              assert.strictEqual(finding.sinkInfo.sinkRule, testCase.sink)
              const sink = expected.sinks.find((candidate) => candidate.name === testCase.sink)!
              assert.deepStrictEqual(finding.sinkInfo.sinkAttribute, [sink.attribute])
              assert.ok(finding.locations[0].physicalLocation.region.startLine > 0)
              const steps = finding.codeFlows
                .flatMap((flow) => flow.threadFlows)
                .flatMap((flow) => flow.locations)
                .map((step) => step.location.physicalLocation)
              assert.ok(steps.length >= 2, `${file}: missing source-to-sink trace`)
              assert.ok(steps.every((step) => step.region.startLine > 0 && step.artifactLocation.uri))
              const snippets = steps.map((step) => step.region.snippet?.text || '')
              assert.ok(
                snippets.some((snippet) => snippet.includes(testCase.source.split('.').pop()!)),
                `${file}: missing source snippet: ${snippets.join('\n')}`
              )
              assert.ok(
                snippets.some((snippet) => snippet.includes(testCase.sink!)),
                `${file}: missing sink snippet`
              )
            }
          })
      })
    })
})
