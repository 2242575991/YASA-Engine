import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

type Language = 'python' | 'java'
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
type Case = { name: string; body: string; sink?: string; sanitizer?: string; clean?: boolean }
type PhysicalLocation = { artifactLocation: { uri: string }; region: { startLine: number; snippet?: { text: string } } }
type Finding = {
  level: string
  entrypoint: { functionName: string; packageName?: string }
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags?: string
  locations: { physicalLocation: PhysicalLocation }[]
  codeFlows: { threadFlows: { locations: { location: { physicalLocation: PhysicalLocation } }[] }[] }[]
}

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr65-validation-artifacts')
const languages: Language[] = ['python', 'java']
const settings = {
  python: { checker: 'taint_flow_python_input', analyzer: 'PythonAnalyzer', extension: 'py' },
  java: { checker: 'taint_flow_java_input', analyzer: 'JavaAnalyzer', extension: 'java' },
} as const

// Complete portable projections of every JSON in all eight references.
// Live data supplements the snapshot; absent worktrees never weaken this audit.
// Empty and omitted receivers share the same independent callee/fsig projection.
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
  'callee::@alipay/egg-slark.default.generate',
  'callee::@alipay/egg-slark.generate',
  'callee::Chromium',
  'callee::Flask.send_from_directory',
  'callee::JSON.stringify',
  'callee::Model.where',
  'callee::MyModel.objects.raw',
  'callee::MyModel.raw',
  'callee::Runtime.getRuntime().exec',
  'callee::SinkUtil.sink',
  'callee::Template.render',
  'callee::User.query().whereRaw',
  'callee::YAML.stringify',
  'callee::[innerHTML]',
  'callee::__taint_sink',
  'callee::addslashes',
  'callee::aiofiles.open',
  'callee::app.curl',
  'callee::assert',
  'callee::asyncio.create_subprocess_shell',
  'callee::axios',
  'callee::axios.get',
  'callee::axios.post',
  'callee::basename',
  'callee::body',
  'callee::call',
  'callee::call_user_func',
  'callee::call_user_func_array',
  'callee::child_process.exec',
  'callee::child_process.execSync',
  'callee::child_process.spawn',
  'callee::child_process.spawnSync',
  'callee::chmod',
  'callee::chown',
  'callee::conn.Query',
  'callee::conn.QueryOne',
  'callee::conn.Queue',
  'callee::conn.QueueOne',
  'callee::conn.Write',
  'callee::conn.WriteOne',
  'callee::conn.query',
  'callee::connection.query',
  'callee::console.error',
  'callee::console.log',
  'callee::copy',
  'callee::create_function',
  'callee::ctx.app.mysql.query',
  'callee::ctx.curl',
  'callee::ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord',
  'callee::ctx.oneapi.chairmosn.EchoFacade.echo',
  'callee::ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay',
  'callee::ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override',
  'callee::ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override',
  'callee::ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override',
  'callee::ctype_alnum',
  'callee::ctype_alpha',
  'callee::ctype_digit',
  'callee::curl_init',
  'callee::curl_setopt',
  'callee::cursor.execute',
  'callee::dangerouslySetInnerHTML',
  'callee::db.execute_sql',
  'callee::decode_message',
  'callee::dirname',
  'callee::django.http.HttpResponse',
  'callee::django.settings.SECRET_KEY',
  'callee::django.shortcuts.render',
  'callee::dom-iterator.next',
  'callee::dotenv_values',
  'callee::echo',
  'callee::ejs.render',
  'callee::engine.execute',
  'callee::error_log',
  'callee::escapeshellarg',
  'callee::escapeshellcmd',
  'callee::eval',
  'callee::exec',
  'callee::exec.Command',
  'callee::exec.CommandContext',
  'callee::exec.LookPath',
  'callee::execSync',
  'callee::execute',
  'callee::express.static',
  'callee::fastapi.Response',
  'callee::fastapi.responses.HTMLResponse',
  'callee::fetch',
  'callee::file_get_contents',
  'callee::file_put_contents',
  'callee::filter_input',
  'callee::filter_var',
  'callee::flask.Response',
  'callee::flask.render_template',
  'callee::floatval',
  'callee::fopen',
  'callee::fputcsv',
  'callee::fs.createReadStream',
  'callee::fs.readFileSync',
  'callee::fs.writeFileSync',
  'callee::fsockopen',
  'callee::fwrite',
  'callee::get',
  'callee::get_argument',
  'callee::get_arguments',
  'callee::get_json',
  'callee::getenv',
  'callee::handle_request',
  'callee::handlebars.compile',
  'callee::header',
  'callee::header_remove',
  'callee::htmlentities',
  'callee::htmlspecialchars',
  'callee::http.Get',
  'callee::http.NewRequest',
  'callee::http.Post',
  'callee::http.client.HTTPConnection.request',
  'callee::http.request',
  'callee::http_response_code',
  'callee::httpx.AsyncClient.get',
  'callee::include',
  'callee::include_once',
  'callee::insecure_channel',
  'callee::intval',
  'callee::invocation_metadata',
  'callee::is_numeric',
  'callee::json',
  'callee::json.xxdumps',
  'callee::ldap_list',
  'callee::ldap_read',
  'callee::ldap_search',
  'callee::libxml_disable_entity_loader',
  'callee::load',
  'callee::loads',
  'callee::logging.Logger.error',
  'callee::logging.Logger.info',
  'callee::logging.exception',
  'callee::mkdir',
  'callee::move_uploaded_file',
  'callee::msgpack.encode',
  'callee::mysql2.createConnection.query',
  'callee::mysql_query',
  'callee::mysqli_multi_query',
  'callee::mysqli_prepare',
  'callee::mysqli_query',
  'callee::mysqli_real_escape_string',
  'callee::node-fetch',
  'callee::node-serialize.unserialize',
  'callee::node:vm.runInContext',
  'callee::node:vm.runInNewContext',
  'callee::node:vm.runInThisContext',
  'callee::node:vm2.VM.run',
  'callee::nunjucks.renderString',
  'callee::on_event',
  'callee::on_message',
  'callee::open',
  'callee::os.execl',
  'callee::os.execle',
  'callee::os.execlp',
  'callee::os.execlpe',
  'callee::os.execv',
  'callee::os.execve',
  'callee::os.execvp',
  'callee::os.execvpe',
  'callee::os.popen',
  'callee::os.remove',
  'callee::os.rename',
  'callee::os.system',
  'callee::parse_args',
  'callee::parse_qs',
  'callee::passthru',
  'callee::pathlib.Path.write_text',
  'callee::pcntl_exec',
  'callee::pg_escape_literal',
  'callee::pg_escape_string',
  'callee::pg_query',
  'callee::pg_query_params',
  'callee::pickle.dump',
  'callee::pickle.dumps',
  'callee::pickle.loads',
  'callee::pino.info',
  'callee::popen',
  'callee::preg_replace',
  'callee::print',
  'callee::printf',
  'callee::prisma.$queryRawUnsafe',
  'callee::proc_open',
  'callee::proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::pug.renderFile',
  'callee::raw',
  'callee::rawurlencode',
  'callee::read',
  'callee::read_string',
  'callee::readfile',
  'callee::readline',
  'callee::realpath',
  'callee::receive_json',
  'callee::receive_text',
  'callee::rename',
  'callee::request',
  'callee::request.urlopen',
  'callee::requests.get',
  'callee::requests.post',
  'callee::require',
  'callee::require_once',
  'callee::res.end',
  'callee::res.json',
  'callee::res.send',
  'callee::res.sendFile',
  'callee::res.status().send',
  'callee::rimraf',
  'callee::rmdir',
  'callee::rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::sequelize.query',
  'callee::session.execute',
  'callee::set',
  'callee::setcookie',
  'callee::setrawcookie',
  'callee::shell_exec',
  'callee::shelljs.exec',
  'callee::shutil.move',
  'callee::simplexml_load_file',
  'callee::simplexml_load_string',
  'callee::smtplib.SMTP.sendmail',
  'callee::spawnSync',
  'callee::squirrel.Delete',
  'callee::squirrel.Expr',
  'callee::squirrel.Insert',
  'callee::squirrel.Select',
  'callee::squirrel.Update',
  'callee::ssh2-sftp-client.get',
  'callee::ssh2-sftp-client.put',
  'callee::strip_tags',
  'callee::structlog.get_logger().msg',
  'callee::subprocess.Popen',
  'callee::subprocess.call',
  'callee::subprocess.run',
  'callee::syslog',
  'callee::system',
  'callee::tempnam',
  'callee::this.app.curl',
  'callee::this.app.mysql.query',
  'callee::this.ctx.app.mysql.query',
  'callee::this.ctx.curl',
  'callee::this.ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord',
  'callee::this.ctx.oneapi.chairmosn.EchoFacade.echo',
  'callee::this.ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay',
  'callee::this.ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::this.ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::this.ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override',
  'callee::this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override',
  'callee::this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override',
  'callee::this.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord',
  'callee::this.oneapi.chairmosn.EchoFacade.echo',
  'callee::this.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay',
  'callee::this.proxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::this.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::this.proxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::this.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList',
  'callee::this.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo',
  'callee::this.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum',
  'callee::tmpfile',
  'callee::traceback.print_exc',
  'callee::unlink',
  'callee::unserialize',
  'callee::urlencode',
  'callee::urllib.request.urlopen',
  'callee::urlopen',
  'callee::v-html',
  'callee::vm.runInContext',
  'callee::vm.runInNewContext',
  'callee::vm.runInThisContext',
  'callee::vm2.VM.run',
  'callee::vprintf',
  'callee::winston.info',
  'callee::yaml.dump',
  'callee::yaml.load',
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
    identities: 1320,
    sha256: '944458e98ff8254694ae7b81edaafa944e7592d43cd0dd782082cad7a63dc2c5',
    contentSHA256: '13bdde74de31bdff25bd022557510c25b960db13f4ba7b898da765045f4a289a',
    additions: [],
  },
  PR4: {
    files: 12,
    identities: 1346,
    sha256: '8d4e7e8a5792f068d57fe33c966b24d1392a2936808d5621e4537b7de87ac72b',
    contentSHA256: '46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a',
    additions: [
      'callee::NextResponse.redirect',
      'callee::Number',
      'callee::encodeURIComponent',
      'callee::fs.promises.readFile',
      'callee::fs/promises.readFile',
      'callee::http.get',
      'callee::next/headers.cookies',
      'callee::next/headers.headers',
      'callee::next/navigation.redirect',
      'callee::next/server.NextResponse.redirect',
      'callee::parseInt',
      'callee::path.basename',
      'callee::res.redirect',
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
    identities: 1369,
    sha256: 'ce47a83e8c3a23e40cd7903513fe7ed3d78cabe074829748299efa8bedc68bdd',
    contentSHA256: '01e4e262858b7b52d13347f848c51433786bb80e632ae716bd9d6c7f046d7729',
    additions: [
      'callee::DOMPurify.sanitize',
      'callee::Function',
      'callee::Request.input',
      'callee::Request.query',
      'callee::document.write',
      'callee::encodeURIComponent',
      'callee::knex.raw',
      'callee::path.basename',
      'callee::res.redirect',
      'callee::searchParams.get',
      'callee::validator.escape',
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
    identities: 1436,
    sha256: '8f527cd661bd14099a2c57953c3215440ca5c48683df204b29fbc5baeeff0d11',
    contentSHA256: '6a97d493551c98c000921425b13debd4239068b3bdc5773009c947eb18447d66',
    additions: [
      'callee::Blade.render',
      'callee::DB.raw',
      'callee::DB.select',
      'callee::Handlebars.SafeString',
      'callee::Pattern.quote',
      'callee::RegExp.escape',
      'callee::Request.cookie',
      'callee::Request.header',
      'callee::_.escape',
      'callee::e',
      'callee::flask.make_response',
      'callee::flask.render_template_string',
      'callee::globalThis.RegExp',
      'callee::got.get',
      'callee::he.encode',
      'callee::html.escape',
      'callee::httpx.get',
      'callee::jinja2.Template',
      'callee::knex.schema.raw',
      'callee::markupsafe.escape',
      'callee::pickle.load',
      'callee::prisma.$executeRawUnsafe',
      'callee::re.compile',
      'callee::re.escape',
      'callee::request.getContent',
      'callee::request.getPayload',
      'callee::request.get_data',
      'callee::request.get_signed_cookie',
      'callee::request.headers.get',
      'callee::request.query_params.get',
      'callee::shlex.quote',
      'callee::sqlalchemy.text',
      'callee::subprocess.check_output',
      'callee::subprocess.getoutput',
      'callee::undici.request',
      'callee::vm.compileFunction',
      'callee::yaml.unsafe_load',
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
    identities: 1437,
    sha256: 'a25c2c7e1a6a56c9522b748bde1f576718e1c4766d44bafb15d00d40069faa66',
    contentSHA256: 'd3b2f8ab297197992d6026d54d1163ff87dad87e3b47cc790e7ce2ba91f564b3',
    additions: [
      'callee:*fiber.Ctx:GetReqHeaders',
      'callee:*fiber.Ctx:Queries',
      'callee:*http.Request:PathValue',
      'callee:*net.Dialer:DialContext',
      'callee:*template.Template:Parse',
      'callee::aiohttp.ClientSession.get',
      'callee::axios.request',
      'callee::bleach.clean',
      'callee::child_process.execFileSync',
      'callee::django.utils.html.escape',
      'callee::django.utils.safestring.mark_safe',
      'callee::entities.escapeText',
      'callee::fs.promises.unlink',
      'callee::fs.promises.writeFile',
      'callee::importlib.import_module',
      'callee::lodash.template',
      'callee::lxml.etree.fromstring',
      'callee::mako.template.Template',
      'callee::mssql.Request.batch',
      'callee::pug.render',
      'callee::reply.send',
      'callee::request.COOKIES.get',
      'callee::request.META.get',
      'callee::request.match_info.get',
      'callee::sanitizeHtml',
      'callee::shutil.rmtree',
      'callee::tarfile.TarFile.extractall',
      'callee::xml.dom.minidom.parseString',
      'callee::xml.sax.saxutils.escape',
      'callee::xss',
      'callee::zipfile.ZipFile.extractall',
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
    identities: 1440,
    sha256: '6e10a7f28d870feba91b656be01ceab9701747aea5a4c4402d5957945efb1e6c',
    contentSHA256: 'a8038985655d1f20a02c6c75f361b7ad20cd1a68d5a2c7de390dc514d4b58bbe',
    additions: [
      'callee::Socket',
      'callee::chi.URLParam',
      'callee::ctx.PostBody',
      'callee::ctx.UserValue',
      'callee::django.utils.html.conditional_escape',
      'callee::esc_attr',
      'callee::esc_html',
      'callee::esc_textarea',
      'callee::gzopen',
      'callee::highlight_file',
      'callee::httpx.post',
      'callee::httpx.put',
      'callee::jinja2.Environment.from_string',
      'callee::ldap_modify',
      'callee::lxml.etree.XML',
      'callee::marshal.loads',
      'callee::nh3.clean',
      'callee::parse_ini_file',
      'callee::pg_prepare',
      'callee::pg_send_query',
      'callee::pg_send_query_params',
      'callee::print_r',
      'callee::readgzfile',
      'callee::request.args.get',
      'callee::request.form.get',
      'callee::request.getParsedBody',
      'callee::request.getQueryParam',
      'callee::request.getServerParam',
      'callee::request.get_cookie',
      'callee::sanic.response.html',
      'callee::shelve.open',
      'callee::tempfile.mktemp',
      'callee::tornado.escape.xhtml_escape',
      'callee::urllib.request.urlretrieve',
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
    identities: 1437,
    sha256: '5c519ae885a0b97a32bdcc997c284f1d88a2b95d94407026ec5f06532a37fbfe',
    contentSHA256: '92f5ad7a78574abf0cae7710f798328e2b18411aadd5910d4a43d8aad20ee5fd',
    additions: [
      'callee::args.Peek',
      'callee::axios.delete',
      'callee::axios.put',
      'callee::django.utils.html.json_script',
      'callee::entities.encodeHTML',
      'callee::entities.encodeXML',
      'callee::fs.promises.access',
      'callee::fs.promises.copyFile',
      'callee::fs.promises.mkdir',
      'callee::fs.promises.rename',
      'callee::fs.promises.rm',
      'callee::h3.send',
      'callee::he.escape',
      'callee::header.PeekCookie',
      'callee::httpx.delete',
      'callee::httpx.patch',
      'callee::lxml.etree.parse',
      'callee::markupsafe.Markup.escape',
      'callee::os.rmdir',
      'callee::os.unlink',
      'callee::regex.compile',
      'callee::request.get_body_argument',
      'callee::request.get_header',
      'callee::request.get_query_argument',
      'callee::requests.request',
      'callee::shutil.copyfile',
      'callee::starlette.responses.HTMLResponse',
      'callee::undici.fetch',
      'callee::uri.LastPathSegment',
      'callee::xml.sax.saxutils.quoteattr',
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
  PR62: {
    files: 13,
    identities: 1440,
    sha256: '1d114c16dcca6f00ff5ed512983f7a0233f4c6b5e04cd5338f3792b13e598f5a',
    contentSHA256: 'ae5652cf84bf538f4574a2a28e21d87c794feb0be1b675aa6c830fc3f64382ef',
    additions: [
      'callee::aiohttp.request',
      'callee::bottle.html_escape',
      'callee::chameleon.PageTemplate',
      'callee::django.template.defaultfilters.force_escape',
      'callee::environment.compile_expression',
      'callee::flask.redirect',
      'callee::jinja2.filters.do_forceescape',
      'callee::lookup.get_template',
      'callee::mako.filters.html_escape',
      'callee::markupsafe.escape_silent',
      'callee::os.posix_spawn',
      'callee::os.spawnv',
      'callee::psycopg.sql.SQL',
      'callee::pyramid.response.Response',
      'callee::regex.escape',
      'callee::regex.fullmatch',
      'callee::request.GET.get',
      'callee::request.POST.get',
      'callee::request.cookies.get',
      'callee::request.get_secure_cookie',
      'callee::request.matchdict.get',
      'callee::request.path_params.get',
      'callee::requests.head',
      'callee::shutil.copytree',
      'callee::sqlalchemy.literal_column',
      'callee::sqlite3.connect',
      'callee::subprocess.getstatusoutput',
      'callee::urllib3.request',
      'callee::xml.etree.ElementTree.parse',
      'callee::yaml.unsafe_load_all',
      'callee:freemarker.template.Configuration:getTemplate',
      'callee:io.micronaut.http.HttpRequest:getPath',
      'callee:io.netty.handler.codec.http.HttpHeaders:getAsString',
      'callee:jakarta.persistence.EntityManager:createQuery',
      'callee:jakarta.servlet.http.HttpServletRequest:getParameter',
      'callee:jakarta.servlet.http.HttpServletRequest:getRequestedSessionId',
      'callee:jakarta.ws.rs.core.HttpHeaders:getHeaderString',
      'callee:jakarta.xml.bind.Unmarshaller:unmarshal',
      'callee:java.lang.String:replaceFirst',
      'callee:java.lang.System:loadLibrary',
      'callee:java.nio.file.Files:createLink',
      'callee:java.nio.file.Files:createSymbolicLink',
      'callee:java.nio.file.Files:move',
      'callee:java.nio.file.Files:newBufferedReader',
      'callee:java.nio.file.Files:newBufferedWriter',
      'callee:java.nio.file.Files:setPosixFilePermissions',
      'callee:java.sql.Connection:prepareCall',
      'callee:java.sql.Connection:prepareStatement',
      'callee:java.util.regex.Matcher:quoteReplacement',
      'callee:org.apache.commons.text.StringEscapeUtils:escapeHtml3',
      'callee:org.apache.wicket.util.string.Strings:escapeMarkup',
      'callee:org.hibernate.Session:createMutationQuery',
      'callee:org.hibernate.Session:createSelectionQuery',
      'callee:org.jsoup.nodes.Element:html',
      'callee:org.jsoup.nodes.Entities:escape',
      'callee:org.springframework.jdbc.core.JdbcTemplate:batchUpdate',
      'callee:org.springframework.jdbc.core.JdbcTemplate:queryForObject',
      'callee:org.springframework.web.util.ServletRequestUtils:getStringParameter',
      'callee:org.unbescape.html.HtmlEscape:escapeHtml4Xml',
      'callee:org.unbescape.html.HtmlEscape:escapeHtml5Xml',
      'sanitizer:bottle.html_escape',
      'sanitizer:django.template.defaultfilters.force_escape',
      'sanitizer:escape',
      'sanitizer:escapeHtml3',
      'sanitizer:escapeHtml4Xml',
      'sanitizer:escapeHtml5Xml',
      'sanitizer:escapeMarkup',
      'sanitizer:jinja2.filters.do_forceescape',
      'sanitizer:mako.filters.html_escape',
      'sanitizer:markupsafe.escape_silent',
      'sanitizer:quoteReplacement',
      'sanitizer:regex.escape',
      'sink:aiohttp.request',
      'sink:batchUpdate',
      'sink:chameleon.PageTemplate',
      'sink:createLink',
      'sink:createMutationQuery',
      'sink:createQuery',
      'sink:createSelectionQuery',
      'sink:createSymbolicLink',
      'sink:environment.compile_expression',
      'sink:flask.redirect',
      'sink:getTemplate',
      'sink:html',
      'sink:loadLibrary',
      'sink:lookup.get_template',
      'sink:move',
      'sink:newBufferedReader',
      'sink:newBufferedWriter',
      'sink:os.posix_spawn',
      'sink:os.spawnv',
      'sink:prepareCall',
      'sink:prepareStatement',
      'sink:psycopg.sql.SQL',
      'sink:pyramid.response.Response',
      'sink:queryForObject',
      'sink:regex.fullmatch',
      'sink:replaceFirst',
      'sink:requests.head',
      'sink:setPosixFilePermissions',
      'sink:shutil.copytree',
      'sink:sqlalchemy.literal_column',
      'sink:sqlite3.connect',
      'sink:subprocess.getstatusoutput',
      'sink:unmarshal',
      'sink:urllib3.request',
      'sink:xml.etree.ElementTree.parse',
      'sink:yaml.unsafe_load_all',
      'source:getAsString',
      'source:getHeaderString',
      'source:getParameter',
      'source:getPath',
      'source:getRequestedSessionId',
      'source:getStringParameter',
      'source:request.GET.get',
      'source:request.POST.get',
      'source:request.cookies.get',
      'source:request.get_secure_cookie',
      'source:request.matchdict.get',
      'source:request.path_params.get',
    ],
  },
}
const metadata: Record<
  Language,
  {
    sources: { name: string; expression: string }[]
    sinks: { name: string; call: string }[]
    sanitizers: { id: string; expression: string; sink: string; wrongSink: string }[]
  }
> = {
  python: {
    sources: [
      {
        name: 'request.get_param',
        expression: 'request.get_param("input")',
      },
      {
        name: 'request.get_param_as_json',
        expression: 'request.get_param_as_json("input")',
      },
      {
        name: 'request.get_media',
        expression: 'request.get_media()',
      },
      {
        name: 'request.params.get',
        expression: 'request.params.get("input")',
      },
      {
        name: 'cherrypy.request.headers.get',
        expression: 'cherrypy.request.headers.get("X-Input")',
      },
      {
        name: 'context.invocation_metadata',
        expression: 'context.invocation_metadata()[0][1]',
      },
    ],
    sinks: [
      {
        name: 'ssh.exec_command',
        call: 'ssh.exec_command($)',
      },
      {
        name: 'connection.run',
        call: 'connection.run($)',
      },
      {
        name: 'connection.local',
        call: 'connection.local($)',
      },
      {
        name: 'pg.fetch',
        call: 'pg.fetch($)',
      },
      {
        name: 'pg.fetchrow',
        call: 'pg.fetchrow($)',
      },
      {
        name: 'mysql_cursor.executemany',
        call: 'mysql_cursor.executemany($, [("fixed-value",)])',
      },
      {
        name: 'collection.find',
        call: 'collection.find($)',
      },
      {
        name: 'collection.aggregate',
        call: 'collection.aggregate($)',
      },
      {
        name: 'motor_collection.find_one',
        call: 'motor_collection.find_one($)',
      },
      {
        name: 'tar.extract',
        call: 'tar.extract("fixed-member", $)',
      },
      {
        name: 'shutil.unpack_archive',
        call: 'shutil.unpack_archive($, "fixed-target")',
      },
      {
        name: 'shutil.copy',
        call: 'shutil.copy($, "fixed-target")',
      },
      {
        name: 'shutil.chown',
        call: 'shutil.chown($, user="fixed-user")',
      },
      {
        name: 'importlib.machinery.SourceFileLoader',
        call: 'importlib.machinery.SourceFileLoader("fixed-module", $)',
      },
      {
        name: 'importlib.util.spec_from_file_location',
        call: 'importlib.util.spec_from_file_location("fixed-module", $)',
      },
      {
        name: 'lxml.etree.XSLT',
        call: 'lxml.etree.XSLT(lxml.etree.XML($))',
      },
      {
        name: 'bottle.HTTPResponse',
        call: 'bottle.HTTPResponse($)',
      },
      {
        name: 'glob.glob',
        call: 'glob.glob($)',
      },
    ],
    sanitizers: [
      {
        expression: 'nh3.clean_text($)',
        id: 'ext10.python.nh3-text',
        sink: 'bottle.HTTPResponse',
        wrongSink: 'ssh.exec_command',
      },
      {
        expression: 'mako.filters.xml_escape($)',
        id: 'ext10.python.mako-xml-text',
        sink: 'bottle.HTTPResponse',
        wrongSink: 'ssh.exec_command',
      },
      {
        expression: 'mako.filters.html_entities_escape($)',
        id: 'ext10.python.mako-entities',
        sink: 'bottle.HTTPResponse',
        wrongSink: 'ssh.exec_command',
      },
      {
        expression: 'bs4.dammit.EntitySubstitution.substitute_html($)',
        id: 'ext10.python.bs4-html-text',
        sink: 'bottle.HTTPResponse',
        wrongSink: 'ssh.exec_command',
      },
      {
        expression: 'bs4.dammit.EntitySubstitution.substitute_xml($)',
        id: 'ext10.python.bs4-xml-text',
        sink: 'bottle.HTTPResponse',
        wrongSink: 'ssh.exec_command',
      },
      {
        expression: 'glob.escape($)',
        id: 'ext10.python.glob-literal',
        sink: 'glob.glob',
        wrongSink: 'ssh.exec_command',
      },
    ],
  },
  java: {
    sources: [
      {
        name: 'getFormAttribute',
        expression: 'vertxRequest.getFormAttribute("input")',
      },
      {
        name: 'getRelativePath',
        expression: 'exchange.getRelativePath()',
      },
      {
        name: 'host',
        expression: 'playRequest.host()',
      },
      {
        name: 'readEntity',
        expression: 'jerseyRequest.readEntity(String.class)',
      },
      {
        name: 'formParam',
        expression: 'javalin.formParam("input")',
      },
      {
        name: 'getEntityAsText',
        expression: 'restletRequest.getEntityAsText()',
      },
    ],
    sinks: [
      {
        name: 'fetchOne',
        call: 'dsl.fetchOne($);',
      },
      {
        name: 'fetchValue',
        call: 'dsl.fetchValue($);',
      },
      {
        name: 'resultQuery',
        call: 'dsl.resultQuery($);',
      },
      {
        name: 'createUpdate',
        call: 'handle.createUpdate($);',
      },
      {
        name: 'createScript',
        call: 'handle.createScript($);',
      },
      {
        name: 'stringTemplate',
        call: 'Expressions.stringTemplate($);',
      },
      {
        name: 'booleanTemplate',
        call: 'Expressions.booleanTemplate($);',
      },
      {
        name: 'executeCommand',
        call: 'mongo.executeCommand($);',
      },
      {
        name: 'invokeFunction',
        call: 'script.invokeFunction($);',
      },
      {
        name: 'run',
        call: 'groovyShell.run($, "fixed-script", new String[0]);',
      },
      {
        name: 'me',
        call: 'Eval.me($);',
      },
      {
        name: 'getValue',
        call: 'Ognl.getValue($, null);',
      },
      {
        name: 'readValue',
        call: 'mapper.readValue($, Object.class);',
      },
      {
        name: 'fromXML',
        call: 'xstream.fromXML($);',
      },
      {
        name: 'readAllLines',
        call: 'Files.readAllLines(Path.of($));',
      },
      {
        name: 'writeString',
        call: 'Files.writeString(Path.of($), "fixed-data");',
      },
      {
        name: 'parseText',
        call: 'DocumentHelper.parseText("<root>" + $ + "</root>");',
      },
      {
        name: 'get',
        call: 'Request.get($);',
      },
    ],
    sanitizers: [
      {
        expression: 'encoder.encodeForXML($)',
        id: 'ext10.java.esapi-xml-text',
        sink: 'parseText',
        wrongSink: 'fetchOne',
      },
      {
        expression: 'encoder.encodeForXMLAttribute($)',
        id: 'ext10.java.esapi-xml-attribute',
        sink: 'parseText',
        wrongSink: 'fetchOne',
      },
      {
        expression: 'Encode.forXmlContent($)',
        id: 'ext10.java.owasp-xml-text',
        sink: 'parseText',
        wrongSink: 'fetchOne',
      },
      {
        expression: 'Encode.forXmlAttribute($)',
        id: 'ext10.java.owasp-xml-attribute',
        sink: 'parseText',
        wrongSink: 'fetchOne',
      },
      {
        expression: 'StringEscapeUtils.escapeXml10($)',
        id: 'ext10.java.commons-xml10',
        sink: 'parseText',
        wrongSink: 'fetchOne',
      },
      {
        expression: 'StringEscapeUtils.escapeXml11($)',
        id: 'ext10.java.commons-xml11',
        sink: 'parseText',
        wrongSink: 'fetchOne',
      },
    ],
  },
}

function packPath(language: Language): string {
  return path.join(root, `resource/example-rule-config/rule_config_${language}_extended_ext10.json`)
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

// Deliberately independent: language, checker, args and attributes cannot
// rescue a duplicate kind/fsig; a different kind cannot rescue callee/fsig.
function identities(kind: Kind, rule: Rule): string[] {
  return [
    ...(rule.fsig ? [`${kind}:${rule.fsig}`] : []),
    ...(rule.fsig ? [`callee:${rule.calleeType || ''}:${rule.fsig}`] : []),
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
  const snapshots = new Map<string, Set<string>>()
  const audit: {
    reference: string
    mode: string
    files: number
    identities: number
    inventorySHA256: string
    contentSHA256?: string
  }[] = []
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
      contentSHA256: digest(
        files.map((file) => `${file.name}:${createHash('sha256').update(file.text).digest('hex')}`)
      ),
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
    for (const [label, directory] of [
      ['baseline', 'worktrees/baseline'],
      ['PR29', 'worktrees-wave12/pr29'],
      ['PR36', 'worktrees-wave14/pr36'],
      ['PR43', 'worktrees-wave16/pr43'],
      ['PR51', 'worktrees-wave18/pr51'],
      ['PR55', 'worktrees-wave19/pr55'],
      ['PR62', 'worktrees-wave20/pr62'],
    ]) {
      const env = `YASA_${label.toUpperCase()}_ROOT`
      inspectDirectory(
        label,
        path.join(process.env[env] || path.resolve(root, '../..', directory), 'resource/example-rule-config'),
        !!process.env[env]
      )
    }
    if (process.env.YASA_PR4_ROOT)
      inspectDirectory('PR4', path.join(process.env.YASA_PR4_ROOT, 'resource/example-rule-config'), true)
    else {
      const tree = spawnSync('git', ['ls-tree', '-r', '--name-only', '1ca2046', 'resource/example-rule-config'], {
        cwd: root,
        encoding: 'utf8',
      })
      if (tree.status === 0)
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
              return { name: path.posix.basename(name), text: result.stdout }
            })
        )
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

function call(language: Language, name: string, value: string): string {
  const sink = metadata[language].sinks.find((candidate) => candidate.name === name)
  assert.ok(sink, `missing fixture ${language}:${name}`)
  return sink.call.replace(/\$/g, () => value)
}

function cases(language: Language): Case[] {
  const data = metadata[language]
  const declare = (expression: string) =>
    language === 'java' ? `String input = ${expression};` : `input = ${expression}`
  const declared = declare(data.sources[0].expression)
  const end = language === 'java' ? ';' : ''
  const matrix: Case[] = [
    ...data.sources.map((source, index) => ({
      name: `Source${index}`,
      body: `${declare(source.expression)}\n${call(language, data.sinks[0].name, 'input')}`,
      sink: data.sinks[0].name,
    })),
    ...data.sinks.flatMap((sink, index) => [
      { name: `Sink${index}`, body: `${declared}\n${call(language, sink.name, 'input')}`, sink: sink.name },
      { name: `Constant${index}`, body: `${declared}\n${call(language, sink.name, '"fixed-example"')}`, clean: true },
    ]),
    ...data.sanitizers.flatMap((sanitizer, index) => {
      const expression = sanitizer.expression.replace(/\$/g, 'input')
      return [
        {
          name: `Sanitized${index}`,
          body: `${declared}\n${call(language, sanitizer.sink, expression)}`,
          sink: sanitizer.sink,
          sanitizer: sanitizer.id,
        },
        {
          name: `WrongContext${index}`,
          body: `${declared}\n${call(language, sanitizer.wrongSink, expression)}`,
          sink: sanitizer.wrongSink,
        },
        {
          name: `IgnoredReturn${index}`,
          body: `${declared}\n${expression}${end}\n${call(language, sanitizer.sink, 'input')}`,
          sink: sanitizer.sink,
        },
      ]
    }),
    {
      name: 'Reassigned',
      body: `${declared}\ninput = "fixed-example"${end}\n${call(language, data.sinks[0].name, 'input')}`,
      clean: true,
    },
    {
      name: 'Unselected',
      body: `${declared}\n${language === 'python' ? 'mysql_cursor.executemany("SELECT %s", [(input,)])' : 'Files.writeString(Path.of("fixed-output"), input);'}`,
      clean: true,
    },
  ]
  if (language === 'python') {
    for (const method of ['unpack_archive', 'copy'])
      matrix.push({
        name: `Destination${method}`,
        body: `${declared}\nshutil.${method}("fixed-source", input)`,
        sink: `shutil.${method}`,
      })
    matrix.push({
      name: 'NH3Options',
      body: `${declared}\nbottle.HTTPResponse(nh3.clean_text(input, tags={"b"}))`,
      sink: 'bottle.HTTPResponse',
    })
    matrix.push({
      name: 'BS4Options',
      body: `${declared}\nbottle.HTTPResponse(bs4.dammit.EntitySubstitution.substitute_xml(input, True))`,
      sink: 'bottle.HTTPResponse',
    })
  } else {
    matrix.push({
      name: 'WrongReceiver',
      body: `${declared}\nDocumentHelper.parseText("<root>" + otherEncoder.encodeForXML(input) + "</root>");`,
      sink: 'parseText',
    })
  }
  return matrix
}

function filename(language: Language, name: string): string {
  return `${name}.${settings[language].extension}`
}

function fixture(language: Language, name: string, body: string): string {
  if (language === 'python')
    return `import cherrypy, shutil, importlib.machinery, importlib.util, lxml.etree, bottle, glob, nh3, mako.filters, bs4.dammit
def run(request, context, ssh, connection, pg, mysql_cursor, collection, motor_collection, tar):
${body
  .split('\n')
  .map((line) => `    ${line}`)
  .join('\n')}
`
  return `package ext10;
import java.lang.String;
import java.lang.Object;
import io.vertx.core.http.HttpServerRequest;
import io.undertow.server.HttpServerExchange;
import org.jooq.DSLContext;
import org.jdbi.v3.core.Handle;
import com.querydsl.core.types.dsl.Expressions;
import org.springframework.data.mongodb.core.MongoTemplate;
import javax.script.Invocable;
import groovy.lang.GroovyShell;
import groovy.util.Eval;
import ognl.Ognl;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.thoughtworks.xstream.XStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.dom4j.DocumentHelper;
import org.apache.hc.client5.http.fluent.Request;
import org.owasp.esapi.Encoder;
import org.owasp.encoder.Encode;
import org.apache.commons.text.StringEscapeUtils;
public class ${name} {
  public static void run(HttpServerRequest vertxRequest, HttpServerExchange exchange,
    play.mvc.Http.Request playRequest, org.glassfish.jersey.server.ContainerRequest jerseyRequest,
    io.javalin.http.Context javalin, org.restlet.Request restletRequest, DSLContext dsl,
    Handle handle, MongoTemplate mongo, Invocable script, GroovyShell groovyShell,
    ObjectMapper mapper, XStream xstream, Encoder encoder, example.OtherEncoder otherEncoder) throws Exception {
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

// Each scan starts a fresh real CLI process. Fixture programs are never run.
// Missing parsers, malformed reports and dropped entrypoints are hard failures.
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
    'ONLY_CUSTOM',
    '--report',
    output,
    '--intermediate-dir',
    path.join(output, 'intermediate'),
    project,
  ]
  if (language === 'python') {
    const sdk = process.env.YASA_UAST4PY || process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
    assert.ok(fs.existsSync(sdk), 'missing real Python parser: set YASA_UAST4PY or YASA_UAST_SDK_PATH')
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
  fs.writeFileSync(path.join(output, 'command.json'), JSON.stringify([process.execPath, ...args], null, 2))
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

describe('Extended Python and Java RuleConfigs batch 10', function () {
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
    if (Config) Object.assign(Config, savedConfig)
  })

  it('has exactly 60 rules and zero internal collisions under all three independent projections', () => {
    const all = languages.flatMap((language) => entries(readPacks(packPath(language))[0]))
    assert.strictEqual(all.length, 60)
    const keys = all.flatMap(({ kind, rule }) => identities(kind, rule))
    assert.strictEqual(new Set(keys).size, keys.length)
    assert.strictEqual(keys.length, 120)
  })
  it('preserves the full eight-way portable snapshot and dynamically audits every available reference', () => {
    const portable = referenceInventory(false)
    assert.strictEqual(portable.audit.length, 8)
    assert.strictEqual(portable.prior.size, 1978)
    assert.ok(portable.audit.every((row) => row.mode === 'snapshot'))
    for (const key of portable.prior) assert.ok(inventory.prior.has(key), `lost portable identity: ${key}`)
    for (const language of languages)
      for (const { kind, rule } of entries(readPacks(packPath(language))[0]))
        for (const key of identities(kind, rule)) assert.ok(!portable.prior.has(key), `portable collision: ${key}`)
    if (process.env.YASA_REQUIRE_ALL_REFERENCES === '1')
      for (const label of Object.keys(referenceSnapshots))
        assert.ok(inventory.available.has(label), `missing live ${label}`)
  })
  it('compares kind/fsig independently of receiver, and callee/fsig independently of kind', () => {
    const first = identities('sink', { fsig: 'probe', calleeType: 'first' })
    assert.ok(identities('sink', { fsig: 'probe', calleeType: 'second' }).includes(first[0]))
    assert.ok(identities('source', { fsig: 'probe', calleeType: 'first' }).includes(first[1]))
    assert.deepStrictEqual(identities('source', { path: 'request.probe' }), ['source:request.probe'])
    assert.ok(identities('source', { fsig: 'probe' }).includes('callee::probe'))
    assert.ok(identities('sanitizer', { fsig: 'probe', calleeType: '' }).includes('callee::probe'))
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
      it('uses one exact checker and 6 sources / 18 sinks / 6 return-value sanitizers', () => {
        assert.strictEqual(packs.length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, [settings[language].checker])
        assert.deepStrictEqual(Object.keys(pack.sources), ['FuncCallReturnValueTaintSource'])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.ok(Array.isArray(pack.sanitizers))
        assert.deepStrictEqual(
          (['source', 'sink', 'sanitizer'] as Kind[]).map((kind) => all.filter((entry) => entry.kind === kind).length),
          [6, 18, 6]
        )
        assert.deepStrictEqual(
          Object.values(pack.sources)
            .flat()
            .map((rule) => rule.fsig),
          metadata[language].sources.map((source) => source.name)
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink.map((rule) => rule.fsig),
          metadata[language].sinks.map((sink) => sink.name)
        )
        assert.deepStrictEqual(
          (pack.sanitizers as Rule[]).map((rule) => rule.id),
          metadata[language].sanitizers.map((sanitizer) => sanitizer.id)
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
          assert.strictEqual(!!rule.calleeType, language === 'java')
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(rule.args?.length && rule.args.every((arg) => /^\d+$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
          }
          if (kind === 'sink') {
            assert.ok(rule.attribute?.startsWith(language === 'python' ? 'Python' : 'Java'))
            for (const sanitizerId of rule.sanitizerIds || [])
              assert.strictEqual((pack.sanitizers as Rule[]).filter((s) => s.id === sanitizerId).length, 1)
            const expected = metadata[language].sanitizers.filter((s) => s.sink === rule.fsig).map((s) => s.id)
            assert.deepStrictEqual(rule.sanitizerIds || [], expected)
          }
          if (kind === 'sanitizer') {
            assert.ok(rule.id?.startsWith(`ext10.${language}.`))
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, 'SANITIZER.FILTER_BY_FUNCTIONCALL')
            assert.strictEqual(rule.argNum, 1)
            assert.deepStrictEqual(rule.args, ['0'])
            assert.strictEqual(
              pack.sinks.FuncCallTaintSink.filter((sink) => sink.sanitizerIds?.includes(rule.id!)).length,
              1
            )
          }
        })
        it(`has no eight-way historical collision for ${id}`, () => {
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
          const configured = readPacks(packPath(language))
          configured[0].entrypoints = matrix.map((testCase) => {
            const file = filename(language, testCase.name)
            fs.writeFileSync(path.join(project, file), fixture(language, testCase.name, testCase.body))
            return {
              filePath: language === 'java' ? '' : `/${file}`,
              functionName: 'run',
              ...(language === 'java' ? { packageName: `ext10.${testCase.name}` } : {}),
            }
          })
          production = runCLI(language, project, path.join(directory, 'production'), configured, matrix.length)
          const noSources = JSON.parse(JSON.stringify(configured)) as Pack[]
          noSources[0].sources = {}
          withoutSources = runCLI(language, project, path.join(directory, 'without-sources'), noSources, matrix.length)
          const noSanitizers = JSON.parse(JSON.stringify(configured)) as Pack[]
          noSanitizers[0].sanitizers = []
          withoutSanitizers = runCLI(
            language,
            project,
            path.join(directory, 'without-sanitizers'),
            noSanitizers,
            matrix.length
          )
          fs.writeFileSync(
            path.join(artifacts, `${language}-latest.json`),
            JSON.stringify(
              {
                directory,
                cases: matrix.length,
                clean: matrix.filter((c) => c.clean).length,
                production: production.length,
                withoutSources: withoutSources.length,
                withoutSanitizers: withoutSanitizers.length,
                tagged: production.filter((finding) => tags(finding).length).length,
              },
              null,
              2
            )
          )
        })
        it('completes three scans with exact finding counts and zero flows when sources are removed', () => {
          assert.deepStrictEqual(withoutSources, [])
          assert.strictEqual(production.length, matrix.filter((testCase) => !testCase.clean).length)
          assert.strictEqual(withoutSanitizers.length, production.length)
        })
        for (const testCase of matrix)
          it(`${testCase.name}: ${testCase.clean ? 'zero false positives' : testCase.sanitizer ? 'exact contextual return-value tag' : 'exact unmitigated flow'}`, () => {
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
            assert.strictEqual(matches.length, 1, `${file}: ${JSON.stringify(matches)}`)
            assert.strictEqual(untagged.length, 1, `sanitizer-removal lost ${file}`)
            assert.deepStrictEqual(tags(matches[0]), testCase.sanitizer ? [testCase.sanitizer] : [], file)
            assert.deepStrictEqual(tags(untagged[0]), [], file)
            for (const finding of [...matches, ...untagged]) {
              assert.strictEqual(finding.level, 'error')
              assert.strictEqual(finding.entrypoint.functionName, 'run')
              if (language === 'java') assert.strictEqual(finding.entrypoint.packageName, `ext10.${testCase.name}`)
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
              const sourceText = fixture(language, testCase.name, testCase.body)
              const sourceLines = sourceText.split('\n')
              assert.ok(
                steps.every(
                  (step) =>
                    step.region.startLine > 0 &&
                    step.region.startLine <= sourceLines.length &&
                    step.artifactLocation.uri
                )
              )
              const sinkLine = testCase.body.split('\n').slice(-1)[0].trim()
              const expectedSinkLine = sourceLines.findIndex((line) => line.trim() === sinkLine) + 1
              assert.ok(expectedSinkLine > 0)
              assert.strictEqual(finding.locations[0].physicalLocation.region.startLine, expectedSinkLine)
              for (const step of steps) {
                assert.strictEqual(
                  path.basename(decodeURIComponent(step.artifactLocation.uri).replace(/\\/g, '/')),
                  file
                )
                assert.ok(
                  step.region.snippet?.text?.includes(sourceLines[step.region.startLine - 1].trim()),
                  `${file}: trace snippet does not contain its source line`
                )
              }
              const snippets = steps.map((step) => step.region.snippet?.text || '')
              assert.ok(
                snippets.some((snippet) =>
                  metadata[language].sources.some((source) => snippet.includes(source.name.split('.').pop()!))
                ),
                `${file}: source missing from trace`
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
