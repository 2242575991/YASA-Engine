import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'

type Kind = 'source' | 'sink' | 'sanitizer'
type PackName = 'cloud_runtime' | 'framework_sink'
type Rule = {
  path?: string
  fsig?: string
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
  entrypoints?: { filePath: string; functionName: string }[]
}
type ReferenceSnapshot = {
  files: number
  identities: number
  sha256: string
  contentSHA256: string
  fileHashes: Record<string, string>
  additions: string[]
  removals: string[]
}
type ReferenceAudit = {
  reference: string
  mode: 'live' | 'snapshot'
  files: number
  identities: number
  inventorySHA256: string
  contentSHA256: string
  matchesSnapshotContent?: boolean
}
type SinkCase = {
  fsig: string
  attribute: string
  args: string[]
  call: (value: string) => string
  sanitizerIds?: string[]
}
type SanitizerCase = {
  id: string
  fsig: string
  sink: number
  wrongSink: number
  contextualValue?: (value: string) => string
  inputValue?: (value: string) => string
}
type FixtureCase = {
  name: string
  body: string
  source: string
  sink: number
  sanitizer?: SanitizerCase
  clean?: boolean
  file?: string
  sourceLine?: number
  sinkLine?: number
  sanitizerLine?: number
}
type PhysicalLocation = {
  artifactLocation: { uri: string }
  region: { startLine: number; snippet?: { text: string } }
}
type SanitizerTag = {
  id: string
  sanitizerType: string
  sanitizerScenario: string
  fileName: string
  beginLine: number
  codeSnippet: string
}
type Finding = {
  sinkInfo: { sinkRule: string; sinkAttribute: string[] }
  matchedSanitizerTags?: string
  locations: { physicalLocation: PhysicalLocation }[]
  codeFlows: { threadFlows: { locations: { location: { physicalLocation: PhysicalLocation } }[] }[] }[]
}
type ScanResult = { findings: Finding[]; durationMs: number; directory: string; sarifPresent: boolean }

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr66-validation-artifacts')
const packNames: PackName[] = ['cloud_runtime', 'framework_sink']
const returnScenario = 'SANITIZER.FILTER_BY_FUNCTIONCALL'

// Complete language-independent projections from all 110 JSON files in eight references.
const baselineSnapshot: string[] = [
  '["callee","","@alipay/egg-slark.default.generate"]',
  '["callee","","@alipay/egg-slark.generate"]',
  '["callee","","Chromium"]',
  '["callee","","Flask.send_from_directory"]',
  '["callee","","JSON.stringify"]',
  '["callee","","Model.where"]',
  '["callee","","MyModel.objects.raw"]',
  '["callee","","MyModel.raw"]',
  '["callee","","Runtime.getRuntime().exec"]',
  '["callee","","SinkUtil.sink"]',
  '["callee","","Template.render"]',
  '["callee","","User.query().whereRaw"]',
  '["callee","","YAML.stringify"]',
  '["callee","","[innerHTML]"]',
  '["callee","","__taint_sink"]',
  '["callee","","addslashes"]',
  '["callee","","aiofiles.open"]',
  '["callee","","app.curl"]',
  '["callee","","assert"]',
  '["callee","","asyncio.create_subprocess_shell"]',
  '["callee","","axios"]',
  '["callee","","axios.get"]',
  '["callee","","axios.post"]',
  '["callee","","basename"]',
  '["callee","","body"]',
  '["callee","","call"]',
  '["callee","","call_user_func"]',
  '["callee","","call_user_func_array"]',
  '["callee","","child_process.exec"]',
  '["callee","","child_process.execSync"]',
  '["callee","","child_process.spawn"]',
  '["callee","","child_process.spawnSync"]',
  '["callee","","chmod"]',
  '["callee","","chown"]',
  '["callee","","conn.Query"]',
  '["callee","","conn.QueryOne"]',
  '["callee","","conn.Queue"]',
  '["callee","","conn.QueueOne"]',
  '["callee","","conn.Write"]',
  '["callee","","conn.WriteOne"]',
  '["callee","","conn.query"]',
  '["callee","","connection.query"]',
  '["callee","","console.error"]',
  '["callee","","console.log"]',
  '["callee","","copy"]',
  '["callee","","create_function"]',
  '["callee","","ctx.app.mysql.query"]',
  '["callee","","ctx.curl"]',
  '["callee","","ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]',
  '["callee","","ctx.oneapi.chairmosn.EchoFacade.echo"]',
  '["callee","","ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]',
  '["callee","","ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]',
  '["callee","","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]',
  '["callee","","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]',
  '["callee","","ctype_alnum"]',
  '["callee","","ctype_alpha"]',
  '["callee","","ctype_digit"]',
  '["callee","","curl_init"]',
  '["callee","","curl_setopt"]',
  '["callee","","cursor.execute"]',
  '["callee","","dangerouslySetInnerHTML"]',
  '["callee","","db.execute_sql"]',
  '["callee","","decode_message"]',
  '["callee","","dirname"]',
  '["callee","","django.http.HttpResponse"]',
  '["callee","","django.settings.SECRET_KEY"]',
  '["callee","","django.shortcuts.render"]',
  '["callee","","dom-iterator.next"]',
  '["callee","","dotenv_values"]',
  '["callee","","echo"]',
  '["callee","","ejs.render"]',
  '["callee","","engine.execute"]',
  '["callee","","error_log"]',
  '["callee","","escapeshellarg"]',
  '["callee","","escapeshellcmd"]',
  '["callee","","eval"]',
  '["callee","","exec"]',
  '["callee","","exec.Command"]',
  '["callee","","exec.CommandContext"]',
  '["callee","","exec.LookPath"]',
  '["callee","","execSync"]',
  '["callee","","execute"]',
  '["callee","","express.static"]',
  '["callee","","fastapi.Response"]',
  '["callee","","fastapi.responses.HTMLResponse"]',
  '["callee","","fetch"]',
  '["callee","","file_get_contents"]',
  '["callee","","file_put_contents"]',
  '["callee","","filter_input"]',
  '["callee","","filter_var"]',
  '["callee","","flask.Response"]',
  '["callee","","flask.render_template"]',
  '["callee","","floatval"]',
  '["callee","","fopen"]',
  '["callee","","fputcsv"]',
  '["callee","","fs.createReadStream"]',
  '["callee","","fs.readFileSync"]',
  '["callee","","fs.writeFileSync"]',
  '["callee","","fsockopen"]',
  '["callee","","fwrite"]',
  '["callee","","get"]',
  '["callee","","get_argument"]',
  '["callee","","get_arguments"]',
  '["callee","","get_json"]',
  '["callee","","getenv"]',
  '["callee","","handle_request"]',
  '["callee","","handlebars.compile"]',
  '["callee","","header"]',
  '["callee","","header_remove"]',
  '["callee","","htmlentities"]',
  '["callee","","htmlspecialchars"]',
  '["callee","","http.Get"]',
  '["callee","","http.NewRequest"]',
  '["callee","","http.Post"]',
  '["callee","","http.client.HTTPConnection.request"]',
  '["callee","","http.request"]',
  '["callee","","http_response_code"]',
  '["callee","","httpx.AsyncClient.get"]',
  '["callee","","include"]',
  '["callee","","include_once"]',
  '["callee","","insecure_channel"]',
  '["callee","","intval"]',
  '["callee","","invocation_metadata"]',
  '["callee","","is_numeric"]',
  '["callee","","json"]',
  '["callee","","json.xxdumps"]',
  '["callee","","ldap_list"]',
  '["callee","","ldap_read"]',
  '["callee","","ldap_search"]',
  '["callee","","libxml_disable_entity_loader"]',
  '["callee","","load"]',
  '["callee","","loads"]',
  '["callee","","logging.Logger.error"]',
  '["callee","","logging.Logger.info"]',
  '["callee","","logging.exception"]',
  '["callee","","mkdir"]',
  '["callee","","move_uploaded_file"]',
  '["callee","","msgpack.encode"]',
  '["callee","","mysql2.createConnection.query"]',
  '["callee","","mysql_query"]',
  '["callee","","mysqli_multi_query"]',
  '["callee","","mysqli_prepare"]',
  '["callee","","mysqli_query"]',
  '["callee","","mysqli_real_escape_string"]',
  '["callee","","node-fetch"]',
  '["callee","","node-serialize.unserialize"]',
  '["callee","","node:vm.runInContext"]',
  '["callee","","node:vm.runInNewContext"]',
  '["callee","","node:vm.runInThisContext"]',
  '["callee","","node:vm2.VM.run"]',
  '["callee","","nunjucks.renderString"]',
  '["callee","","on_event"]',
  '["callee","","on_message"]',
  '["callee","","open"]',
  '["callee","","os.execl"]',
  '["callee","","os.execle"]',
  '["callee","","os.execlp"]',
  '["callee","","os.execlpe"]',
  '["callee","","os.execv"]',
  '["callee","","os.execve"]',
  '["callee","","os.execvp"]',
  '["callee","","os.execvpe"]',
  '["callee","","os.popen"]',
  '["callee","","os.remove"]',
  '["callee","","os.rename"]',
  '["callee","","os.system"]',
  '["callee","","parse_args"]',
  '["callee","","parse_qs"]',
  '["callee","","passthru"]',
  '["callee","","pathlib.Path.write_text"]',
  '["callee","","pcntl_exec"]',
  '["callee","","pg_escape_literal"]',
  '["callee","","pg_escape_string"]',
  '["callee","","pg_query"]',
  '["callee","","pg_query_params"]',
  '["callee","","pickle.dump"]',
  '["callee","","pickle.dumps"]',
  '["callee","","pickle.loads"]',
  '["callee","","pino.info"]',
  '["callee","","popen"]',
  '["callee","","preg_replace"]',
  '["callee","","print"]',
  '["callee","","printf"]',
  '["callee","","prisma.$queryRawUnsafe"]',
  '["callee","","proc_open"]',
  '["callee","","proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","pug.renderFile"]',
  '["callee","","raw"]',
  '["callee","","rawurlencode"]',
  '["callee","","read"]',
  '["callee","","read_string"]',
  '["callee","","readfile"]',
  '["callee","","readline"]',
  '["callee","","realpath"]',
  '["callee","","receive_json"]',
  '["callee","","receive_text"]',
  '["callee","","rename"]',
  '["callee","","request"]',
  '["callee","","request.urlopen"]',
  '["callee","","requests.get"]',
  '["callee","","requests.post"]',
  '["callee","","require"]',
  '["callee","","require_once"]',
  '["callee","","res.end"]',
  '["callee","","res.json"]',
  '["callee","","res.send"]',
  '["callee","","res.sendFile"]',
  '["callee","","res.status().send"]',
  '["callee","","rimraf"]',
  '["callee","","rmdir"]',
  '["callee","","rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","sequelize.query"]',
  '["callee","","session.execute"]',
  '["callee","","set"]',
  '["callee","","setcookie"]',
  '["callee","","setrawcookie"]',
  '["callee","","shell_exec"]',
  '["callee","","shelljs.exec"]',
  '["callee","","shutil.move"]',
  '["callee","","simplexml_load_file"]',
  '["callee","","simplexml_load_string"]',
  '["callee","","smtplib.SMTP.sendmail"]',
  '["callee","","spawnSync"]',
  '["callee","","squirrel.Delete"]',
  '["callee","","squirrel.Expr"]',
  '["callee","","squirrel.Insert"]',
  '["callee","","squirrel.Select"]',
  '["callee","","squirrel.Update"]',
  '["callee","","ssh2-sftp-client.get"]',
  '["callee","","ssh2-sftp-client.put"]',
  '["callee","","strip_tags"]',
  '["callee","","structlog.get_logger().msg"]',
  '["callee","","subprocess.Popen"]',
  '["callee","","subprocess.call"]',
  '["callee","","subprocess.run"]',
  '["callee","","syslog"]',
  '["callee","","system"]',
  '["callee","","tempnam"]',
  '["callee","","this.app.curl"]',
  '["callee","","this.app.mysql.query"]',
  '["callee","","this.ctx.app.mysql.query"]',
  '["callee","","this.ctx.curl"]',
  '["callee","","this.ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]',
  '["callee","","this.ctx.oneapi.chairmosn.EchoFacade.echo"]',
  '["callee","","this.ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]',
  '["callee","","this.ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","this.ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","this.ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]',
  '["callee","","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]',
  '["callee","","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]',
  '["callee","","this.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]',
  '["callee","","this.oneapi.chairmosn.EchoFacade.echo"]',
  '["callee","","this.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]',
  '["callee","","this.proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","this.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","this.proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","this.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["callee","","this.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["callee","","this.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["callee","","tmpfile"]',
  '["callee","","traceback.print_exc"]',
  '["callee","","unlink"]',
  '["callee","","unserialize"]',
  '["callee","","urlencode"]',
  '["callee","","urllib.request.urlopen"]',
  '["callee","","urlopen"]',
  '["callee","","v-html"]',
  '["callee","","vm.runInContext"]',
  '["callee","","vm.runInNewContext"]',
  '["callee","","vm.runInThisContext"]',
  '["callee","","vm2.VM.run"]',
  '["callee","","vprintf"]',
  '["callee","","winston.info"]',
  '["callee","","yaml.dump"]',
  '["callee","","yaml.load"]',
  '["callee","*","exec"]',
  '["callee","*","getAllGetAndPost"]',
  '["callee","*","getAllRequest"]',
  '["callee","*","getCookie"]',
  '["callee","*","getEnv"]',
  '["callee","*","getHeader"]',
  '["callee","*","getPost"]',
  '["callee","*","getQuery"]',
  '["callee","*","getRequest"]',
  '["callee","*","getUnSafeData"]',
  '["callee","*","input"]',
  '["callee","*","multi_query"]',
  '["callee","*","param"]',
  '["callee","*","prepare"]',
  '["callee","*","query"]',
  '["callee","*","queryColumn"]',
  '["callee","*","queryValue"]',
  '["callee","*Collection","Aggregate"]',
  '["callee","*Collection","CountDocuments"]',
  '["callee","*Collection","DeleteMany"]',
  '["callee","*Collection","DeleteOne"]',
  '["callee","*Collection","Distinct"]',
  '["callee","*Collection","Find"]',
  '["callee","*Collection","FindOne"]',
  '["callee","*Collection","FindOneAndDelete"]',
  '["callee","*Collection","FindOneAndReplace"]',
  '["callee","*Collection","FindOneAndUpdate"]',
  '["callee","*Collection","ReplaceOne"]',
  '["callee","*Collection","UpdateMany"]',
  '["callee","*Collection","UpdateOne"]',
  '["callee","*Collection","Watch"]',
  '["callee","*DB","Get"]',
  '["callee","*DB","MustExec"]',
  '["callee","*DB","NamedExec"]',
  '["callee","*DB","NamedQuery"]',
  '["callee","*DB","Queryx"]',
  '["callee","*DB","Select"]',
  '["callee","*Engine","Alias"]',
  '["callee","*Engine","And"]',
  '["callee","*Engine","Exec"]',
  '["callee","*Engine","GroupBy"]',
  '["callee","*Engine","Having"]',
  '["callee","*Engine","In"]',
  '["callee","*Engine","Join"]',
  '["callee","*Engine","NamedQuery"]',
  '["callee","*Engine","NotIn"]',
  '["callee","*Engine","Or"]',
  '["callee","*Engine","OrderBy"]',
  '["callee","*Engine","Query"]',
  '["callee","*Engine","QueryInterface"]',
  '["callee","*Engine","QueryString"]',
  '["callee","*Engine","SQL"]',
  '["callee","*Engine","Select"]',
  '["callee","*Engine","SetExpr"]',
  '["callee","*Engine","Sum"]',
  '["callee","*Engine","SumInt"]',
  '["callee","*Engine","Sums"]',
  '["callee","*Engine","SumsInt"]',
  '["callee","*Engine","Where"]',
  '["callee","*Session","Alias"]',
  '["callee","*Session","And"]',
  '["callee","*Session","Exec"]',
  '["callee","*Session","GroupBy"]',
  '["callee","*Session","Having"]',
  '["callee","*Session","In"]',
  '["callee","*Session","Join"]',
  '["callee","*Session","NamedQuery"]',
  '["callee","*Session","NotIn"]',
  '["callee","*Session","Or"]',
  '["callee","*Session","OrderBy"]',
  '["callee","*Session","Query"]',
  '["callee","*Session","QueryInterface"]',
  '["callee","*Session","QueryString"]',
  '["callee","*Session","SQL"]',
  '["callee","*Session","Select"]',
  '["callee","*Session","SetExpr"]',
  '["callee","*Session","Sum"]',
  '["callee","*Session","SumInt"]',
  '["callee","*Session","Sums"]',
  '["callee","*Session","SumsInt"]',
  '["callee","*Session","Where"]',
  '["callee","*flag.FlagSet","GetString"]',
  '["callee","*gin.Context","Bind"]',
  '["callee","*gin.Context","BindHeader"]',
  '["callee","*gin.Context","BindJSON"]',
  '["callee","*gin.Context","BindQuery"]',
  '["callee","*gin.Context","BindUri"]',
  '["callee","*gin.Context","BindWith"]',
  '["callee","*gin.Context","BindXML"]',
  '["callee","*gin.Context","BindYAML"]',
  '["callee","*gin.Context","ClientIP"]',
  '["callee","*gin.Context","ContentType"]',
  '["callee","*gin.Context","Cookie"]',
  '["callee","*gin.Context","DefaultPostForm"]',
  '["callee","*gin.Context","DefaultQuery"]',
  '["callee","*gin.Context","FormFile"]',
  '["callee","*gin.Context","FullPath"]',
  '["callee","*gin.Context","GetHeader"]',
  '["callee","*gin.Context","GetPostForm"]',
  '["callee","*gin.Context","GetPostFormArray"]',
  '["callee","*gin.Context","GetPostFormMap"]',
  '["callee","*gin.Context","GetQuery"]',
  '["callee","*gin.Context","GetQueryArray"]',
  '["callee","*gin.Context","GetQueryMap"]',
  '["callee","*gin.Context","GetRawData"]',
  '["callee","*gin.Context","GetString"]',
  '["callee","*gin.Context","GetStringMap"]',
  '["callee","*gin.Context","GetStringMapString"]',
  '["callee","*gin.Context","GetStringMapStringSlice"]',
  '["callee","*gin.Context","GetStringSlice"]',
  '["callee","*gin.Context","MustBindWith"]',
  '["callee","*gin.Context","Param"]',
  '["callee","*gin.Context","PostForm"]',
  '["callee","*gin.Context","PostFormArray"]',
  '["callee","*gin.Context","PostFormMap"]',
  '["callee","*gin.Context","Query"]',
  '["callee","*gin.Context","QueryArray"]',
  '["callee","*gin.Context","QueryMap"]',
  '["callee","*gin.Context","SaveUploadedFile"]',
  '["callee","*gin.Context","ShouldBind"]',
  '["callee","*gin.Context","ShouldBindBodyWith"]',
  '["callee","*gin.Context","ShouldBindHeader"]',
  '["callee","*gin.Context","ShouldBindJSON"]',
  '["callee","*gin.Context","ShouldBindQuery"]',
  '["callee","*gin.Context","ShouldBindUri"]',
  '["callee","*gin.Context","ShouldBindWith"]',
  '["callee","*gin.Context","ShouldBindXML"]',
  '["callee","*gin.Context","ShouldBindYAML"]',
  '["callee","*gorm.DB","Create"]',
  '["callee","*gorm.DB","Distinct"]',
  '["callee","*gorm.DB","Exec"]',
  '["callee","*gorm.DB","Find"]',
  '["callee","*gorm.DB","FindInBatches"]',
  '["callee","*gorm.DB","First"]',
  '["callee","*gorm.DB","Group"]',
  '["callee","*gorm.DB","Having"]',
  '["callee","*gorm.DB","Joins"]',
  '["callee","*gorm.DB","Last"]',
  '["callee","*gorm.DB","Not"]',
  '["callee","*gorm.DB","Or"]',
  '["callee","*gorm.DB","Order"]',
  '["callee","*gorm.DB","Pluck"]',
  '["callee","*gorm.DB","Raw"]',
  '["callee","*gorm.DB","Save"]',
  '["callee","*gorm.DB","Scan"]',
  '["callee","*gorm.DB","Select"]',
  '["callee","*gorm.DB","Statement.AddClause"]',
  '["callee","*gorm.DB","Statement.AddClauseIfNotExists"]',
  '["callee","*gorm.DB","Table"]',
  '["callee","*gorm.DB","Take"]',
  '["callee","*gorm.DB","Update"]',
  '["callee","*gorm.DB","UpdateColumn"]',
  '["callee","*gorm.DB","Updates"]',
  '["callee","*gorm.DB","Where"]',
  '["callee","*http.Request","Cookies"]',
  '["callee","*http.Request","FormValue"]',
  '["callee","*http.Request","GetBody"]',
  '["callee","*http.Request","MultipartReader"]',
  '["callee","*http.Request","ParseMultipartForm"]',
  '["callee","*http.Request","PostFormValue"]',
  '["callee","*http.Request","Query"]',
  '["callee","*http.Request","Referer"]',
  '["callee","*http.Request","UserAgent"]',
  '["callee","*mongo.Collection","Find"]',
  '["callee","*mongo.Collection","FindOne"]',
  '["callee","*pflag.FlagSet","GetString"]',
  '["callee","*pg.Conn","Exec"]',
  '["callee","*pg.Conn","ExecContext"]',
  '["callee","*pg.Conn","ExecOne"]',
  '["callee","*pg.Conn","ExecOneContext"]',
  '["callee","*pg.Conn","FormatQuery"]',
  '["callee","*pg.Conn","Prepare"]',
  '["callee","*pg.Conn","Query"]',
  '["callee","*pg.Conn","QueryContext"]',
  '["callee","*pg.Conn","QueryOne"]',
  '["callee","*pg.Conn","QueryOneContext"]',
  '["callee","*pg.DB","Exec"]',
  '["callee","*pg.DB","ExecContext"]',
  '["callee","*pg.DB","ExecOne"]',
  '["callee","*pg.DB","ExecOneContext"]',
  '["callee","*pg.DB","FormatQuery"]',
  '["callee","*pg.DB","Prepare"]',
  '["callee","*pg.DB","Query"]',
  '["callee","*pg.DB","QueryContext"]',
  '["callee","*pg.DB","QueryOne"]',
  '["callee","*pg.DB","QueryOneContext"]',
  '["callee","*pg.Query","ColumnExpr"]',
  '["callee","*pg.Query","For"]',
  '["callee","*pg.Query","FormatQuery"]',
  '["callee","*pg.Query","GroupExpr"]',
  '["callee","*pg.Query","Having"]',
  '["callee","*pg.Query","Join"]',
  '["callee","*pg.Query","OrderExpr"]',
  '["callee","*pg.Query","TableExpr"]',
  '["callee","*pg.Query","Where"]',
  '["callee","*pg.Query","WhereIn"]',
  '["callee","*pg.Query","WhereInMulti"]',
  '["callee","*pg.Query","WhereOr"]',
  '["callee","*pg.Tx","FormatQuery"]',
  '["callee","*pg.Tx","Prepare"]',
  '["callee","*redis.Client","Get"]',
  '["callee","*redis.Client","Set"]',
  '["callee","*redis.Client","XAdd"]',
  '["callee","*redis.Client","XRead"]',
  '["callee","*sql.DB","Begin.Exec"]',
  '["callee","*sql.DB","Begin.ExecContext"]',
  '["callee","*sql.DB","Begin.Query"]',
  '["callee","*sql.DB","BeginTx.Exec"]',
  '["callee","*sql.DB","BeginTx.ExecContext"]',
  '["callee","*sql.DB","BeginTx.Query"]',
  '["callee","*sql.DB","ColumnExpr"]',
  '["callee","*sql.DB","DistinctOn"]',
  '["callee","*sql.DB","Exec"]',
  '["callee","*sql.DB","ExecContext"]',
  '["callee","*sql.DB","For"]',
  '["callee","*sql.DB","GroupExpr"]',
  '["callee","*sql.DB","Having"]',
  '["callee","*sql.DB","ModelTableExpr"]',
  '["callee","*sql.DB","NewRaw"]',
  '["callee","*sql.DB","OrderExpr"]',
  '["callee","*sql.DB","Prepare"]',
  '["callee","*sql.DB","PrepareContext"]',
  '["callee","*sql.DB","Query"]',
  '["callee","*sql.DB","QueryContext"]',
  '["callee","*sql.DB","QueryRow"]',
  '["callee","*sql.DB","QueryRowContext"]',
  '["callee","*sql.DB","Raw"]',
  '["callee","*sql.DB","TableExpr"]',
  '["callee","*sql.DB","Where"]',
  '["callee","*sql.DB","WhereOr"]',
  '["callee","*sqlx.DB","Exec"]',
  '["callee","*sqlx.DB","Get"]',
  '["callee","*sqlx.DB","QueryRowx"]',
  '["callee","*sqlx.DB","Select"]',
  '["callee","*tar.Reader","Next"]',
  '["callee","*xorm.Session","Sql"]',
  '["callee","*zip.File","Open"]',
  '["callee","AlipaySqlEscapeUtil","escapeSql"]',
  '["callee","DOMDocument","load"]',
  '["callee","DOMDocument","loadXML"]',
  '["callee","DbExecuter","execute"]',
  '["callee","GroovyClassLoader","parseClass"]',
  '["callee","GroovySandboxExpressionChecker","getSecureASTCustomizer"]',
  '["callee","PDO","exec"]',
  '["callee","PDO","prepare"]',
  '["callee","PDO","query"]',
  '["callee","PDO","quote"]',
  '["callee","Runtime","exec"]',
  '["callee","Runtime.getRuntime()","exec"]',
  '["callee","SimpleXMLElement","load"]',
  '["callee","SimpleXMLElement","loadXML"]',
  '["callee","SimpleXMLIterator","load"]',
  '["callee","Statement","executeQuery"]',
  '["callee","XMLReader","open"]',
  '["callee","cn.hutool.http.HttpRequest","post"]',
  '["callee","com.alipay.common.security.util.secutils.cmd.AlipayCmdChecker","hookStart"]',
  '["callee","com.alipay.common.security.util.secutils.cmd.CmdParameterChecker","checkCmdParameter"]',
  '["callee","com.squareup.okhttp.Call","execute"]',
  '["callee","encoding/gob","Decode"]',
  '["callee","encoding/json","Unmarshal"]',
  '["callee","encoding/xml","Unmarshal"]',
  '["callee","fmt","Fprintf"]',
  '["callee","gdb.Core","DoCommit"]',
  '["callee","gdb.Core","DoExec"]',
  '["callee","gdb.Core","DoPrepare"]',
  '["callee","gdb.Core","DoQuery"]',
  '["callee","gdb.Core","GetScan"]',
  '["callee","gdb.Core","GetStruct"]',
  '["callee","gdb.Core","GetStructs"]',
  '["callee","gdb.DB","DoCommit"]',
  '["callee","gdb.DB","DoExec"]',
  '["callee","gdb.DB","DoPrepare"]',
  '["callee","gdb.DB","DoQuery"]',
  '["callee","gdb.DB","Exec"]',
  '["callee","gdb.DB","GetAll"]',
  '["callee","gdb.DB","GetArray"]',
  '["callee","gdb.DB","GetCount"]',
  '["callee","gdb.DB","GetOne"]',
  '["callee","gdb.DB","GetScan"]',
  '["callee","gdb.DB","GetStruct"]',
  '["callee","gdb.DB","GetStructs"]',
  '["callee","gdb.DB","GetValue"]',
  '["callee","gdb.DB","Prepare"]',
  '["callee","gdb.DB","Query"]',
  '["callee","gdb.DB","Raw"]',
  '["callee","gdb.TX","DoCommit"]',
  '["callee","gdb.TX","DoExec"]',
  '["callee","gdb.TX","DoPrepare"]',
  '["callee","gdb.TX","DoQuery"]',
  '["callee","gdb.TX","GetScan"]',
  '["callee","gdb.TX","GetStruct"]',
  '["callee","gdb.TX","GetStructs"]',
  '["callee","github.com/gin-gonic/gin.Context","AsciiJSON"]',
  '["callee","github.com/gin-gonic/gin.Context","Data"]',
  '["callee","github.com/gin-gonic/gin.Context","File"]',
  '["callee","github.com/gin-gonic/gin.Context","FileAttachment"]',
  '["callee","github.com/gin-gonic/gin.Context","FileFromFS"]',
  '["callee","github.com/gin-gonic/gin.Context","HTML"]',
  '["callee","github.com/gin-gonic/gin.Context","JSON"]',
  '["callee","github.com/gin-gonic/gin.Context","JSONP"]',
  '["callee","github.com/gin-gonic/gin.Context","PureJSON"]',
  '["callee","github.com/gin-gonic/gin.Context","String"]',
  '["callee","github.com/gin-gonic/gin.Context","XML"]',
  '["callee","github.com/gin-gonic/gin.Context","YAML"]',
  '["callee","github.com/gorilla/mux","Vars"]',
  '["callee","github.com/labstack/echo.Context","HTML"]',
  '["callee","github.com/labstack/echo.Context","JSON"]',
  '["callee","github.com/labstack/echo.Context","Render"]',
  '["callee","github.com/rs/zerolog","Msgf"]',
  '["callee","github.com/rs/zerolog","Printf"]',
  '["callee","github.com/sirupsen/logrus","Infof"]',
  '["callee","github.com/spf13/viper","GetString"]',
  '["callee","go.uber.org/zap","S().Infof"]',
  '["callee","google.golang.org/grpc","SendHeader"]',
  '["callee","google.golang.org/grpc","SetHeader"]',
  '["callee","google.golang.org/grpc/metadata","FromIncomingContext"]',
  '["callee","google.golang.org/grpc/metadata","NewOutgoingContext"]',
  '["callee","google.golang.org/protobuf/proto","Unmarshal"]',
  '["callee","gopkg.in/yaml.v2","Unmarshal"]',
  '["callee","gopkg.in/yaml.v3","Unmarshal"]',
  '["callee","grpc.ServerStream","RecvMsg"]',
  '["callee","html/template","Execute"]',
  '["callee","http","ParseCookie"]',
  '["callee","http","ServeFile"]',
  '["callee","http.Header","Get"]',
  '["callee","http.Header","Values"]',
  '["callee","io","WriteString"]',
  '["callee","io/ioutil","ReadFile"]',
  '["callee","ioutil","ReadAll"]',
  '["callee","java.net.HttpURLConnection","openConnection"]',
  '["callee","java.net.URL","openConnection"]',
  '["callee","java.sql.Statement","executeQuery"]',
  '["callee","javax.script.ScriptEngine","eval"]',
  '["callee","log","Printf"]',
  '["callee","mysqli","multi_query"]',
  '["callee","mysqli","prepare"]',
  '["callee","mysqli","query"]',
  '["callee","mysqli","real_escape_string"]',
  '["callee","net/http","Error"]',
  '["callee","net/http.ResponseWriter","Write"]',
  '["callee","org.apache.http.impl.client.CloseableHttpClient","execute"]',
  '["callee","org.yaml.snakeyaml.Yaml","loadAll"]',
  '["callee","org.yaml.snakeyaml.constructor.SafeConstructor","SafeConstructor"]',
  '["callee","os","Create"]',
  '["callee","os","Getenv"]',
  '["callee","os","OpenFile"]',
  '["callee","os","ReadFile"]',
  '["callee","os","Remove"]',
  '["callee","os","RemoveAll"]',
  '["callee","os","Rename"]',
  '["callee","os/exec","Command"]',
  '["callee","os/exec","CommandContext"]',
  '["callee","syscall","Exec"]',
  '["callee","syscall","StartProcess"]',
  '["callee","text/template","Execute"]',
  '["kind","sanitizer","SafeConstructor"]',
  '["kind","sanitizer","addslashes"]',
  '["kind","sanitizer","basename"]',
  '["kind","sanitizer","checkCmdParameter"]',
  '["kind","sanitizer","ctype_alnum"]',
  '["kind","sanitizer","ctype_alpha"]',
  '["kind","sanitizer","ctype_digit"]',
  '["kind","sanitizer","dirname"]',
  '["kind","sanitizer","escapeSql"]',
  '["kind","sanitizer","escapeshellarg"]',
  '["kind","sanitizer","escapeshellcmd"]',
  '["kind","sanitizer","filter_input"]',
  '["kind","sanitizer","filter_var"]',
  '["kind","sanitizer","floatval"]',
  '["kind","sanitizer","getSecureASTCustomizer"]',
  '["kind","sanitizer","hookStart"]',
  '["kind","sanitizer","htmlentities"]',
  '["kind","sanitizer","htmlspecialchars"]',
  '["kind","sanitizer","intval"]',
  '["kind","sanitizer","is_numeric"]',
  '["kind","sanitizer","libxml_disable_entity_loader"]',
  '["kind","sanitizer","mysqli_real_escape_string"]',
  '["kind","sanitizer","pg_escape_literal"]',
  '["kind","sanitizer","pg_escape_string"]',
  '["kind","sanitizer","preg_replace"]',
  '["kind","sanitizer","quote"]',
  '["kind","sanitizer","rawurlencode"]',
  '["kind","sanitizer","real_escape_string"]',
  '["kind","sanitizer","realpath"]',
  '["kind","sanitizer","strip_tags"]',
  '["kind","sanitizer","urlencode"]',
  '["kind","sink","@alipay/egg-slark.default.generate"]',
  '["kind","sink","@alipay/egg-slark.generate"]',
  '["kind","sink","Aggregate"]',
  '["kind","sink","Alias"]',
  '["kind","sink","And"]',
  '["kind","sink","AsciiJSON"]',
  '["kind","sink","Begin.Exec"]',
  '["kind","sink","Begin.ExecContext"]',
  '["kind","sink","Begin.Query"]',
  '["kind","sink","BeginTx.Exec"]',
  '["kind","sink","BeginTx.ExecContext"]',
  '["kind","sink","BeginTx.Query"]',
  '["kind","sink","Chromium"]',
  '["kind","sink","ColumnExpr"]',
  '["kind","sink","Command"]',
  '["kind","sink","CommandContext"]',
  '["kind","sink","CountDocuments"]',
  '["kind","sink","Create"]',
  '["kind","sink","Data"]',
  '["kind","sink","Decode"]',
  '["kind","sink","DeleteMany"]',
  '["kind","sink","DeleteOne"]',
  '["kind","sink","Distinct"]',
  '["kind","sink","DistinctOn"]',
  '["kind","sink","DoCommit"]',
  '["kind","sink","DoExec"]',
  '["kind","sink","DoPrepare"]',
  '["kind","sink","DoQuery"]',
  '["kind","sink","Error"]',
  '["kind","sink","Exec"]',
  '["kind","sink","ExecContext"]',
  '["kind","sink","ExecOne"]',
  '["kind","sink","ExecOneContext"]',
  '["kind","sink","Execute"]',
  '["kind","sink","File"]',
  '["kind","sink","FileAttachment"]',
  '["kind","sink","FileFromFS"]',
  '["kind","sink","Find"]',
  '["kind","sink","FindInBatches"]',
  '["kind","sink","FindOne"]',
  '["kind","sink","FindOneAndDelete"]',
  '["kind","sink","FindOneAndReplace"]',
  '["kind","sink","FindOneAndUpdate"]',
  '["kind","sink","First"]',
  '["kind","sink","Flask.send_from_directory"]',
  '["kind","sink","For"]',
  '["kind","sink","FormatQuery"]',
  '["kind","sink","Fprintf"]',
  '["kind","sink","Get"]',
  '["kind","sink","GetAll"]',
  '["kind","sink","GetArray"]',
  '["kind","sink","GetCount"]',
  '["kind","sink","GetOne"]',
  '["kind","sink","GetScan"]',
  '["kind","sink","GetStruct"]',
  '["kind","sink","GetStructs"]',
  '["kind","sink","GetValue"]',
  '["kind","sink","Group"]',
  '["kind","sink","GroupBy"]',
  '["kind","sink","GroupExpr"]',
  '["kind","sink","HTML"]',
  '["kind","sink","Having"]',
  '["kind","sink","In"]',
  '["kind","sink","Infof"]',
  '["kind","sink","JSON"]',
  '["kind","sink","JSON.stringify"]',
  '["kind","sink","JSONP"]',
  '["kind","sink","Join"]',
  '["kind","sink","Joins"]',
  '["kind","sink","Last"]',
  '["kind","sink","Model.where"]',
  '["kind","sink","ModelTableExpr"]',
  '["kind","sink","Msgf"]',
  '["kind","sink","MustExec"]',
  '["kind","sink","MyModel.objects.raw"]',
  '["kind","sink","MyModel.raw"]',
  '["kind","sink","NamedExec"]',
  '["kind","sink","NamedQuery"]',
  '["kind","sink","NewRaw"]',
  '["kind","sink","Not"]',
  '["kind","sink","NotIn"]',
  '["kind","sink","OpenFile"]',
  '["kind","sink","Or"]',
  '["kind","sink","Order"]',
  '["kind","sink","OrderBy"]',
  '["kind","sink","OrderExpr"]',
  '["kind","sink","Pluck"]',
  '["kind","sink","Prepare"]',
  '["kind","sink","PrepareContext"]',
  '["kind","sink","Printf"]',
  '["kind","sink","PureJSON"]',
  '["kind","sink","Query"]',
  '["kind","sink","QueryContext"]',
  '["kind","sink","QueryInterface"]',
  '["kind","sink","QueryOne"]',
  '["kind","sink","QueryOneContext"]',
  '["kind","sink","QueryRow"]',
  '["kind","sink","QueryRowContext"]',
  '["kind","sink","QueryString"]',
  '["kind","sink","Queryx"]',
  '["kind","sink","Raw"]',
  '["kind","sink","Remove"]',
  '["kind","sink","RemoveAll"]',
  '["kind","sink","Rename"]',
  '["kind","sink","Render"]',
  '["kind","sink","ReplaceOne"]',
  '["kind","sink","Runtime.getRuntime().exec"]',
  '["kind","sink","S().Infof"]',
  '["kind","sink","SQL"]',
  '["kind","sink","Select"]',
  '["kind","sink","SendHeader"]',
  '["kind","sink","ServeFile"]',
  '["kind","sink","SetExpr"]',
  '["kind","sink","SetHeader"]',
  '["kind","sink","SinkUtil.sink"]',
  '["kind","sink","Sql"]',
  '["kind","sink","StartProcess"]',
  '["kind","sink","Statement.AddClause"]',
  '["kind","sink","Statement.AddClauseIfNotExists"]',
  '["kind","sink","String"]',
  '["kind","sink","Sum"]',
  '["kind","sink","SumInt"]',
  '["kind","sink","Sums"]',
  '["kind","sink","SumsInt"]',
  '["kind","sink","Table"]',
  '["kind","sink","TableExpr"]',
  '["kind","sink","Take"]',
  '["kind","sink","Template.render"]',
  '["kind","sink","Unmarshal"]',
  '["kind","sink","UpdateMany"]',
  '["kind","sink","UpdateOne"]',
  '["kind","sink","User.query().whereRaw"]',
  '["kind","sink","Watch"]',
  '["kind","sink","Where"]',
  '["kind","sink","WhereIn"]',
  '["kind","sink","WhereInMulti"]',
  '["kind","sink","WhereOr"]',
  '["kind","sink","Write"]',
  '["kind","sink","WriteString"]',
  '["kind","sink","XML"]',
  '["kind","sink","YAML"]',
  '["kind","sink","YAML.stringify"]',
  '["kind","sink","[innerHTML]"]',
  '["kind","sink","__taint_sink"]',
  '["kind","sink","aiofiles.open"]',
  '["kind","sink","app.curl"]',
  '["kind","sink","assert"]',
  '["kind","sink","asyncio.create_subprocess_shell"]',
  '["kind","sink","axios"]',
  '["kind","sink","axios.get"]',
  '["kind","sink","axios.post"]',
  '["kind","sink","call_user_func"]',
  '["kind","sink","call_user_func_array"]',
  '["kind","sink","child_process.exec"]',
  '["kind","sink","child_process.execSync"]',
  '["kind","sink","child_process.spawn"]',
  '["kind","sink","child_process.spawnSync"]',
  '["kind","sink","chmod"]',
  '["kind","sink","chown"]',
  '["kind","sink","conn.Query"]',
  '["kind","sink","conn.QueryOne"]',
  '["kind","sink","conn.Queue"]',
  '["kind","sink","conn.QueueOne"]',
  '["kind","sink","conn.Write"]',
  '["kind","sink","conn.WriteOne"]',
  '["kind","sink","conn.query"]',
  '["kind","sink","connection.query"]',
  '["kind","sink","console.error"]',
  '["kind","sink","console.log"]',
  '["kind","sink","copy"]',
  '["kind","sink","create_function"]',
  '["kind","sink","ctx.app.mysql.query"]',
  '["kind","sink","ctx.curl"]',
  '["kind","sink","ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]',
  '["kind","sink","ctx.oneapi.chairmosn.EchoFacade.echo"]',
  '["kind","sink","ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]',
  '["kind","sink","ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]',
  '["kind","sink","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]',
  '["kind","sink","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]',
  '["kind","sink","curl_init"]',
  '["kind","sink","curl_setopt"]',
  '["kind","sink","cursor.execute"]',
  '["kind","sink","dangerouslySetInnerHTML"]',
  '["kind","sink","db.execute_sql"]',
  '["kind","sink","django.http.HttpResponse"]',
  '["kind","sink","django.settings.SECRET_KEY"]',
  '["kind","sink","django.shortcuts.render"]',
  '["kind","sink","dom-iterator.next"]',
  '["kind","sink","echo"]',
  '["kind","sink","ejs.render"]',
  '["kind","sink","engine.execute"]',
  '["kind","sink","error_log"]',
  '["kind","sink","eval"]',
  '["kind","sink","exec"]',
  '["kind","sink","exec.Command"]',
  '["kind","sink","exec.CommandContext"]',
  '["kind","sink","exec.LookPath"]',
  '["kind","sink","execSync"]',
  '["kind","sink","execute"]',
  '["kind","sink","executeQuery"]',
  '["kind","sink","express.static"]',
  '["kind","sink","fastapi.Response"]',
  '["kind","sink","fastapi.responses.HTMLResponse"]',
  '["kind","sink","fetch"]',
  '["kind","sink","file_get_contents"]',
  '["kind","sink","file_put_contents"]',
  '["kind","sink","flask.Response"]',
  '["kind","sink","flask.render_template"]',
  '["kind","sink","fopen"]',
  '["kind","sink","fputcsv"]',
  '["kind","sink","fs.createReadStream"]',
  '["kind","sink","fs.readFileSync"]',
  '["kind","sink","fs.writeFileSync"]',
  '["kind","sink","fsockopen"]',
  '["kind","sink","fwrite"]',
  '["kind","sink","handlebars.compile"]',
  '["kind","sink","header"]',
  '["kind","sink","header_remove"]',
  '["kind","sink","http.Get"]',
  '["kind","sink","http.NewRequest"]',
  '["kind","sink","http.Post"]',
  '["kind","sink","http.client.HTTPConnection.request"]',
  '["kind","sink","http.request"]',
  '["kind","sink","http_response_code"]',
  '["kind","sink","httpx.AsyncClient.get"]',
  '["kind","sink","include"]',
  '["kind","sink","include_once"]',
  '["kind","sink","json.xxdumps"]',
  '["kind","sink","ldap_list"]',
  '["kind","sink","ldap_read"]',
  '["kind","sink","ldap_search"]',
  '["kind","sink","load"]',
  '["kind","sink","loadAll"]',
  '["kind","sink","loadXML"]',
  '["kind","sink","logging.Logger.error"]',
  '["kind","sink","logging.Logger.info"]',
  '["kind","sink","logging.exception"]',
  '["kind","sink","mkdir"]',
  '["kind","sink","move_uploaded_file"]',
  '["kind","sink","msgpack.encode"]',
  '["kind","sink","multi_query"]',
  '["kind","sink","mysql2.createConnection.query"]',
  '["kind","sink","mysql_query"]',
  '["kind","sink","mysqli_multi_query"]',
  '["kind","sink","mysqli_prepare"]',
  '["kind","sink","mysqli_query"]',
  '["kind","sink","node-fetch"]',
  '["kind","sink","node-serialize.unserialize"]',
  '["kind","sink","node:vm.runInContext"]',
  '["kind","sink","node:vm.runInNewContext"]',
  '["kind","sink","node:vm.runInThisContext"]',
  '["kind","sink","node:vm2.VM.run"]',
  '["kind","sink","nunjucks.renderString"]',
  '["kind","sink","open"]',
  '["kind","sink","openConnection"]',
  '["kind","sink","os.execl"]',
  '["kind","sink","os.execle"]',
  '["kind","sink","os.execlp"]',
  '["kind","sink","os.execlpe"]',
  '["kind","sink","os.execv"]',
  '["kind","sink","os.execve"]',
  '["kind","sink","os.execvp"]',
  '["kind","sink","os.execvpe"]',
  '["kind","sink","os.popen"]',
  '["kind","sink","os.remove"]',
  '["kind","sink","os.rename"]',
  '["kind","sink","os.system"]',
  '["kind","sink","parseClass"]',
  '["kind","sink","passthru"]',
  '["kind","sink","pathlib.Path.write_text"]',
  '["kind","sink","pcntl_exec"]',
  '["kind","sink","pg_query"]',
  '["kind","sink","pg_query_params"]',
  '["kind","sink","pickle.dump"]',
  '["kind","sink","pickle.dumps"]',
  '["kind","sink","pickle.loads"]',
  '["kind","sink","pino.info"]',
  '["kind","sink","popen"]',
  '["kind","sink","post"]',
  '["kind","sink","preg_replace"]',
  '["kind","sink","prepare"]',
  '["kind","sink","print"]',
  '["kind","sink","printf"]',
  '["kind","sink","prisma.$queryRawUnsafe"]',
  '["kind","sink","proc_open"]',
  '["kind","sink","proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","pug.renderFile"]',
  '["kind","sink","query"]',
  '["kind","sink","queryColumn"]',
  '["kind","sink","queryValue"]',
  '["kind","sink","readfile"]',
  '["kind","sink","rename"]',
  '["kind","sink","request"]',
  '["kind","sink","request.urlopen"]',
  '["kind","sink","requests.get"]',
  '["kind","sink","requests.post"]',
  '["kind","sink","require"]',
  '["kind","sink","require_once"]',
  '["kind","sink","res.end"]',
  '["kind","sink","res.json"]',
  '["kind","sink","res.send"]',
  '["kind","sink","res.sendFile"]',
  '["kind","sink","res.status().send"]',
  '["kind","sink","rimraf"]',
  '["kind","sink","rmdir"]',
  '["kind","sink","rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","sequelize.query"]',
  '["kind","sink","session.execute"]',
  '["kind","sink","setcookie"]',
  '["kind","sink","setrawcookie"]',
  '["kind","sink","shell_exec"]',
  '["kind","sink","shelljs.exec"]',
  '["kind","sink","shutil.move"]',
  '["kind","sink","simplexml_load_file"]',
  '["kind","sink","simplexml_load_string"]',
  '["kind","sink","smtplib.SMTP.sendmail"]',
  '["kind","sink","spawnSync"]',
  '["kind","sink","squirrel.Delete"]',
  '["kind","sink","squirrel.Expr"]',
  '["kind","sink","squirrel.Insert"]',
  '["kind","sink","squirrel.Select"]',
  '["kind","sink","squirrel.Update"]',
  '["kind","sink","ssh2-sftp-client.get"]',
  '["kind","sink","ssh2-sftp-client.put"]',
  '["kind","sink","structlog.get_logger().msg"]',
  '["kind","sink","subprocess.Popen"]',
  '["kind","sink","subprocess.call"]',
  '["kind","sink","subprocess.run"]',
  '["kind","sink","syslog"]',
  '["kind","sink","system"]',
  '["kind","sink","tempnam"]',
  '["kind","sink","this.app.curl"]',
  '["kind","sink","this.app.mysql.query"]',
  '["kind","sink","this.ctx.app.mysql.query"]',
  '["kind","sink","this.ctx.curl"]',
  '["kind","sink","this.ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]',
  '["kind","sink","this.ctx.oneapi.chairmosn.EchoFacade.echo"]',
  '["kind","sink","this.ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]',
  '["kind","sink","this.ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","this.ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","this.ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]',
  '["kind","sink","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]',
  '["kind","sink","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]',
  '["kind","sink","this.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]',
  '["kind","sink","this.oneapi.chairmosn.EchoFacade.echo"]',
  '["kind","sink","this.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]',
  '["kind","sink","this.proxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","this.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","this.proxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","this.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]',
  '["kind","sink","this.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]',
  '["kind","sink","this.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]',
  '["kind","sink","tmpfile"]',
  '["kind","sink","traceback.print_exc"]',
  '["kind","sink","unlink"]',
  '["kind","sink","unserialize"]',
  '["kind","sink","urllib.request.urlopen"]',
  '["kind","sink","v-html"]',
  '["kind","sink","vm.runInContext"]',
  '["kind","sink","vm.runInNewContext"]',
  '["kind","sink","vm.runInThisContext"]',
  '["kind","sink","vm2.VM.run"]',
  '["kind","sink","vprintf"]',
  '["kind","sink","winston.info"]',
  '["kind","sink","yaml.dump"]',
  '["kind","sink","yaml.load"]',
  '["kind","source","Bind"]',
  '["kind","source","BindHeader"]',
  '["kind","source","BindJSON"]',
  '["kind","source","BindQuery"]',
  '["kind","source","BindUri"]',
  '["kind","source","BindWith"]',
  '["kind","source","BindXML"]',
  '["kind","source","BindYAML"]',
  '["kind","source","ClientIP"]',
  '["kind","source","ContentType"]',
  '["kind","source","Cookie"]',
  '["kind","source","Cookies"]',
  '["kind","source","Create"]',
  '["kind","source","DefaultPostForm"]',
  '["kind","source","DefaultQuery"]',
  '["kind","source","Exec"]',
  '["kind","source","Find"]',
  '["kind","source","FormFile"]',
  '["kind","source","FormValue"]',
  '["kind","source","FromIncomingContext"]',
  '["kind","source","FullPath"]',
  '["kind","source","Get"]',
  '["kind","source","GetBody"]',
  '["kind","source","GetHeader"]',
  '["kind","source","GetPostForm"]',
  '["kind","source","GetPostFormArray"]',
  '["kind","source","GetPostFormMap"]',
  '["kind","source","GetQuery"]',
  '["kind","source","GetQueryArray"]',
  '["kind","source","GetQueryMap"]',
  '["kind","source","GetRawData"]',
  '["kind","source","GetString"]',
  '["kind","source","GetStringMap"]',
  '["kind","source","GetStringMapString"]',
  '["kind","source","GetStringMapStringSlice"]',
  '["kind","source","GetStringSlice"]',
  '["kind","source","Getenv"]',
  '["kind","source","Joins"]',
  '["kind","source","MultipartReader"]',
  '["kind","source","MustBindWith"]',
  '["kind","source","NewOutgoingContext"]',
  '["kind","source","Next"]',
  '["kind","source","Open"]',
  '["kind","source","Param"]',
  '["kind","source","ParseCookie"]',
  '["kind","source","ParseMultipartForm"]',
  '["kind","source","PostForm"]',
  '["kind","source","PostFormArray"]',
  '["kind","source","PostFormMap"]',
  '["kind","source","PostFormValue"]',
  '["kind","source","Query"]',
  '["kind","source","QueryArray"]',
  '["kind","source","QueryMap"]',
  '["kind","source","QueryRowx"]',
  '["kind","source","Raw"]',
  '["kind","source","ReadAll"]',
  '["kind","source","ReadFile"]',
  '["kind","source","RecvMsg"]',
  '["kind","source","Referer"]',
  '["kind","source","Save"]',
  '["kind","source","SaveUploadedFile"]',
  '["kind","source","Scan"]',
  '["kind","source","Select"]',
  '["kind","source","Set"]',
  '["kind","source","ShouldBind"]',
  '["kind","source","ShouldBindBodyWith"]',
  '["kind","source","ShouldBindHeader"]',
  '["kind","source","ShouldBindJSON"]',
  '["kind","source","ShouldBindQuery"]',
  '["kind","source","ShouldBindUri"]',
  '["kind","source","ShouldBindWith"]',
  '["kind","source","ShouldBindXML"]',
  '["kind","source","ShouldBindYAML"]',
  '["kind","source","Unmarshal"]',
  '["kind","source","Update"]',
  '["kind","source","UpdateColumn"]',
  '["kind","source","Updates"]',
  '["kind","source","UserAgent"]',
  '["kind","source","Values"]',
  '["kind","source","Vars"]',
  '["kind","source","Where"]',
  '["kind","source","XAdd"]',
  '["kind","source","XRead"]',
  '["kind","source","body"]',
  '["kind","source","call"]',
  '["kind","source","decode_message"]',
  '["kind","source","dotenv_values"]',
  '["kind","source","execute"]',
  '["kind","source","get"]',
  '["kind","source","getAllGetAndPost"]',
  '["kind","source","getAllRequest"]',
  '["kind","source","getCookie"]',
  '["kind","source","getEnv"]',
  '["kind","source","getHeader"]',
  '["kind","source","getPost"]',
  '["kind","source","getQuery"]',
  '["kind","source","getRequest"]',
  '["kind","source","getUnSafeData"]',
  '["kind","source","get_argument"]',
  '["kind","source","get_arguments"]',
  '["kind","source","get_json"]',
  '["kind","source","getenv"]',
  '["kind","source","handle_request"]',
  '["kind","source","input"]',
  '["kind","source","insecure_channel"]',
  '["kind","source","invocation_metadata"]',
  '["kind","source","json"]',
  '["kind","source","load"]',
  '["kind","source","loads"]',
  '["kind","source","on_event"]',
  '["kind","source","on_message"]',
  '["kind","source","param"]',
  '["kind","source","parse_args"]',
  '["kind","source","parse_qs"]',
  '["kind","source","raw"]',
  '["kind","source","read"]',
  '["kind","source","read_string"]',
  '["kind","source","readline"]',
  '["kind","source","receive_json"]',
  '["kind","source","receive_text"]',
  '["kind","source","request"]',
  '["kind","source","set"]',
  '["kind","source","urlopen"]',
  '["source","Accepted"]',
  '["source","ActivatedRoute.params"]',
  '["source","ActivatedRoute.queryParams"]',
  '["source","ActivatedRoute.snapshot.data"]',
  '["source","Args"]',
  '["source","Body"]',
  '["source","COOKIES"]',
  '["source","FILES"]',
  '["source","Form"]',
  '["source","GET"]',
  '["source","Headers"]',
  '["source","JSON.parse"]',
  '["source","Key"]',
  '["source","MultipartForm"]',
  '["source","POST"]',
  '["source","Params"]',
  '["source","PostForm"]',
  '["source","Request"]',
  '["source","RoutingKey"]',
  '["source","URL.Path"]',
  '["source","URL.Query"]',
  '["source","URL.RawPath"]',
  '["source","URL.RawQuery"]',
  '["source","Value"]',
  '["source","WebSocket.url"]',
  '["source","YAML.load"]',
  '["source","YAML.parse"]',
  '["source","_COOKIE"]',
  '["source","_FILES"]',
  '["source","_GET"]',
  '["source","_POST"]',
  '["source","_REQUEST"]',
  '["source","_SERVER"]',
  '["source","__taint_src"]',
  '["source","aa"]',
  '["source","advisorId"]',
  '["source","args"]',
  '["source","argv"]',
  '["source","body"]',
  '["source","call.metadata.getMap"]',
  '["source","call.request"]',
  '["source","context.params"]',
  '["source","context.query"]',
  '["source","context.req"]',
  '["source","cookie"]',
  '["source","cookies"]',
  '["source","ctx.get"]',
  '["source","ctx.headers"]',
  '["source","ctx.ip"]',
  '["source","ctx.ips"]',
  '["source","ctx.params"]',
  '["source","ctx.queries"]',
  '["source","ctx.query"]',
  '["source","ctx.req.files"]',
  '["source","ctx.request"]',
  '["source","ctx.request.body"]',
  '["source","ctx.user.userId"]',
  '["source","ctx.userId"]',
  '["source","data"]',
  '["source","debug_port"]',
  '["source","document.cookie"]',
  '["source","environ"]',
  '["source","fetch.body"]',
  '["source","fetch.headers"]',
  '["source","fetch.url"]',
  '["source","file"]',
  '["source","filename"]',
  '["source","files"]',
  '["source","flask.request"]',
  '["source","form"]',
  '["source","fuzzyStr"]',
  '["source","headers"]',
  '["source","history.state"]',
  '["source","ini.parse"]',
  '["source","instId"]',
  '["source","ioredis.get"]',
  '["source","json"]',
  '["source","kwargs"]',
  '["source","localStorage"]',
  '["source","location.hash"]',
  '["source","location.pathname"]',
  '["source","location.search"]',
  '["source","message.key.toString"]',
  '["source","message.value.toString"]',
  '["source","msg.content.toString"]',
  '["source","msg.fields.routingKey"]',
  '["source","msgpack.decode"]',
  '["source","options.headers"]',
  '["source","options.path"]',
  '["source","param"]',
  '["source","params"]',
  '["source","parts"]',
  '["source","path"]',
  '["source","path_params"]',
  '["source","payload.toString"]',
  '["source","postMessage.data"]',
  '["source","process.argv"]',
  '["source","process.env"]',
  '["source","protobufjs.Message.decode"]',
  '["source","query_params"]',
  '["source","querystring.parse"]',
  '["source","redis.get"]',
  '["source","redis.mget"]',
  '["source","redis.xread"]',
  '["source","req.body"]',
  '["source","req.cookies"]',
  '["source","req.file"]',
  '["source","req.files"]',
  '["source","req.get"]',
  '["source","req.headers"]',
  '["source","req.ip"]',
  '["source","req.ips"]',
  '["source","req.method"]',
  '["source","req.params"]',
  '["source","req.query"]',
  '["source","req.route.path"]',
  '["source","req.url"]',
  '["source","request.body"]',
  '["source","request.headers"]',
  '["source","request.params"]',
  '["source","request.query"]',
  '["source","requestMessage"]',
  '["source","sessionStorage"]',
  '["source","sql"]',
  '["source","stream"]',
  '["source","test_a"]',
  '["source","this.ctx.args"]',
  '["source","this.ctx.params"]',
  '["source","this.ctx.queries"]',
  '["source","this.ctx.query"]',
  '["source","this.ctx.request"]',
  '["source","this.ctx.user.userId"]',
  '["source","this.ctx.userId"]',
  '["source","this.route.params"]',
  '["source","this.route.query"]',
  '["source","url.parse.query"]',
  '["source","useLocation"]',
  '["source","useParams"]',
  '["source","useRoute.params"]',
  '["source","useRoute.query"]',
  '["source","useSearchParams"]',
  '["source","userId"]',
  '["source","value"]',
  '["source","values"]',
  '["source","view_args"]',
  '["source","window.name"]',
]

const referenceSnapshots: Record<string, ReferenceSnapshot> = {
  baseline: {
    files: 11,
    identities: 1324,
    sha256: 'b76572ecd8b328b09a9ff85a9f919e28d9dbaa5023bd3b036721aadb7fb84ab9',
    contentSHA256: 'f1db1cb4e6fdf5860277b4eb7d0d3c64bf19c1382f989f99da372b76af22830c',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [],
    removals: [],
  },
  PR4: {
    files: 12,
    identities: 1350,
    sha256: '04f03eed1101667ebefa4f3eb32828eb8fe2a2a1f98ff058be8bb6f0a40b18de',
    contentSHA256: '46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_nextjs.json': '59c57c09192a5396b0de394ef530ddd4c515bd96cee2db3d208acf6abf5bb734',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","NextResponse.redirect"]',
      '["callee","","Number"]',
      '["callee","","encodeURIComponent"]',
      '["callee","","fs.promises.readFile"]',
      '["callee","","fs/promises.readFile"]',
      '["callee","","http.get"]',
      '["callee","","next/headers.cookies"]',
      '["callee","","next/headers.headers"]',
      '["callee","","next/navigation.redirect"]',
      '["callee","","next/server.NextResponse.redirect"]',
      '["callee","","parseInt"]',
      '["callee","","path.basename"]',
      '["callee","","res.redirect"]',
      '["kind","sanitizer","Number"]',
      '["kind","sanitizer","encodeURIComponent"]',
      '["kind","sanitizer","parseInt"]',
      '["kind","sanitizer","path.basename"]',
      '["kind","sink","NextResponse.redirect"]',
      '["kind","sink","fs.promises.readFile"]',
      '["kind","sink","fs/promises.readFile"]',
      '["kind","sink","http.get"]',
      '["kind","sink","next/navigation.redirect"]',
      '["kind","sink","next/server.NextResponse.redirect"]',
      '["kind","sink","res.redirect"]',
      '["kind","source","next/headers.cookies"]',
      '["kind","source","next/headers.headers"]',
    ],
    removals: [],
  },
  PR29: {
    files: 14,
    identities: 1373,
    sha256: '7f359be67a539da6bbde5a29ba146ee2b95f2dbad8bf582372840872826e7bb0',
    contentSHA256: '00b1f5689e3f9b5fac05d6828bb4824b4f76070a83cd06c32f4fecc33cce8789',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_java_spring_security_ext.json': '33c5005645d520205890b56c00bdf387896adfb012ecadc4198e662e09830339',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_js_web_security_ext.json': 'e8321f779f11b8e66296c41e16d87866c5e89dc2455411ef02d82fe060b648ca',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_php_framework_security_ext.json': '586f93f5c78c2fed26804df4324850da1f5d47fba0ceacddfff24c646532c862',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","DOMPurify.sanitize"]',
      '["callee","","Function"]',
      '["callee","","Request.input"]',
      '["callee","","Request.query"]',
      '["callee","","document.write"]',
      '["callee","","encodeURIComponent"]',
      '["callee","","knex.raw"]',
      '["callee","","path.basename"]',
      '["callee","","res.redirect"]',
      '["callee","","searchParams.get"]',
      '["callee","","validator.escape"]',
      '["callee","Class","forName"]',
      '["callee","Integer","parseInt"]',
      '["callee","ProcessBuilder","command"]',
      '["callee","jakarta.servlet.http.Cookie","getValue"]',
      '["callee","jakarta.servlet.http.HttpServletResponse","sendRedirect"]',
      '["callee","java.io.PrintWriter","print"]',
      '["callee","java.nio.file.Files","readAllBytes"]',
      '["callee","java.nio.file.Files","write"]',
      '["callee","org.owasp.esapi.Encoder","encodeForHTML"]',
      '["callee","org.springframework.http.HttpHeaders","getFirst"]',
      '["callee","org.springframework.http.server.reactive.ServerHttpRequest","getQueryParams"]',
      '["callee","org.springframework.web.client.RestTemplate","getForObject"]',
      '["callee","org.springframework.web.multipart.MultipartFile","getOriginalFilename"]',
      '["callee","org.springframework.web.util.HtmlUtils","htmlEscape"]',
      '["kind","sanitizer","DOMPurify.sanitize"]',
      '["kind","sanitizer","encodeForHTML"]',
      '["kind","sanitizer","encodeURIComponent"]',
      '["kind","sanitizer","htmlEscape"]',
      '["kind","sanitizer","parseInt"]',
      '["kind","sanitizer","path.basename"]',
      '["kind","sanitizer","validator.escape"]',
      '["kind","sink","Function"]',
      '["kind","sink","command"]',
      '["kind","sink","document.write"]',
      '["kind","sink","forName"]',
      '["kind","sink","getForObject"]',
      '["kind","sink","knex.raw"]',
      '["kind","sink","readAllBytes"]',
      '["kind","sink","res.redirect"]',
      '["kind","sink","sendRedirect"]',
      '["kind","sink","write"]',
      '["kind","source","Request.input"]',
      '["kind","source","Request.query"]',
      '["kind","source","getFirst"]',
      '["kind","source","getOriginalFilename"]',
      '["kind","source","getQueryParams"]',
      '["kind","source","getValue"]',
      '["kind","source","searchParams.get"]',
    ],
    removals: [],
  },
  PR36: {
    files: 15,
    identities: 1440,
    sha256: 'b22f9a0de25c79a0f4a1b3fffdec1f18f383b00ddd00d3a8afa84d388cea5921',
    contentSHA256: '8428aff82e570628a2d7da728344e3ad80c11d2a1477206654401c142715cd8b',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_java_cloud_security_ext2.json': '68c329c3f573b33524b7842a9b98f9db784af23717e514ca43c210fd9e99d0d1',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_js_modern_security_ext2.json': 'cefa4be15d8ec3551b25675d2b25d26abc5a0316154025d1452a87059a267db9',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_php_modern_security_ext2.json': 'c40d3e67263e5fefe9a89cd1fee60bc22d2d535bbe95e126421dda5e290d9c9c',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_python_web_security_ext2.json': '50762e4872837199cddfdb11d600093492778975c6e215487a123f26b6e4b0ab',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","Blade.render"]',
      '["callee","","DB.raw"]',
      '["callee","","DB.select"]',
      '["callee","","Handlebars.SafeString"]',
      '["callee","","Pattern.quote"]',
      '["callee","","RegExp.escape"]',
      '["callee","","Request.cookie"]',
      '["callee","","Request.header"]',
      '["callee","","_.escape"]',
      '["callee","","e"]',
      '["callee","","flask.make_response"]',
      '["callee","","flask.render_template_string"]',
      '["callee","","globalThis.RegExp"]',
      '["callee","","got.get"]',
      '["callee","","he.encode"]',
      '["callee","","html.escape"]',
      '["callee","","httpx.get"]',
      '["callee","","jinja2.Template"]',
      '["callee","","knex.schema.raw"]',
      '["callee","","markupsafe.escape"]',
      '["callee","","pickle.load"]',
      '["callee","","prisma.$executeRawUnsafe"]',
      '["callee","","re.compile"]',
      '["callee","","re.escape"]',
      '["callee","","request.getContent"]',
      '["callee","","request.getPayload"]',
      '["callee","","request.get_data"]',
      '["callee","","request.get_signed_cookie"]',
      '["callee","","request.headers.get"]',
      '["callee","","request.query_params.get"]',
      '["callee","","shlex.quote"]',
      '["callee","","sqlalchemy.text"]',
      '["callee","","subprocess.check_output"]',
      '["callee","","subprocess.getoutput"]',
      '["callee","","undici.request"]',
      '["callee","","vm.compileFunction"]',
      '["callee","","yaml.unsafe_load"]',
      '["callee","Doctrine\\\\DBAL\\\\Connection","executeStatement"]',
      '["callee","GuzzleHttp\\\\Client","requestAsync"]',
      '["callee","Illuminate\\\\Database\\\\Query\\\\Builder","whereRaw"]',
      '["callee","Laminas\\\\Escaper\\\\Escaper","escapeHtml"]',
      '["callee","Symfony\\\\Component\\\\HttpFoundation\\\\Response","setContent"]',
      '["callee","Twig\\\\Environment","createTemplate"]',
      '["callee","graphql.schema.DataFetchingEnvironment","getArgument"]',
      '["callee","groovy.lang.GroovyShell","evaluate"]',
      '["callee","io.netty.handler.codec.http.HttpRequest","uri"]',
      '["callee","jakarta.servlet.http.HttpServletResponse","setHeader"]',
      '["callee","java.net.URLEncoder","encode"]',
      '["callee","java.util.regex.Pattern","compile"]',
      '["callee","javax.servlet.jsp.JspWriter","println"]',
      '["callee","okhttp3.Request.Builder","url"]',
      '["callee","org.hibernate.Session","createNativeQuery"]',
      '["callee","org.owasp.encoder.Encode","forHtml"]',
      '["callee","org.springframework.http.server.reactive.ServerHttpRequest","getHeaders"]',
      '["callee","org.springframework.web.reactive.function.client.WebClient.UriSpec","uri"]',
      '["callee","org.yaml.snakeyaml.Yaml","loadAs"]',
      '["kind","sanitizer","Pattern.quote"]',
      '["kind","sanitizer","RegExp.escape"]',
      '["kind","sanitizer","_.escape"]',
      '["kind","sanitizer","e"]',
      '["kind","sanitizer","encode"]',
      '["kind","sanitizer","escapeHtml"]',
      '["kind","sanitizer","forHtml"]',
      '["kind","sanitizer","he.encode"]',
      '["kind","sanitizer","html.escape"]',
      '["kind","sanitizer","markupsafe.escape"]',
      '["kind","sanitizer","re.escape"]',
      '["kind","sanitizer","shlex.quote"]',
      '["kind","sink","Blade.render"]',
      '["kind","sink","DB.raw"]',
      '["kind","sink","DB.select"]',
      '["kind","sink","Handlebars.SafeString"]',
      '["kind","sink","compile"]',
      '["kind","sink","createNativeQuery"]',
      '["kind","sink","createTemplate"]',
      '["kind","sink","evaluate"]',
      '["kind","sink","executeStatement"]',
      '["kind","sink","flask.make_response"]',
      '["kind","sink","flask.render_template_string"]',
      '["kind","sink","globalThis.RegExp"]',
      '["kind","sink","got.get"]',
      '["kind","sink","httpx.get"]',
      '["kind","sink","jinja2.Template"]',
      '["kind","sink","knex.schema.raw"]',
      '["kind","sink","loadAs"]',
      '["kind","sink","pickle.load"]',
      '["kind","sink","println"]',
      '["kind","sink","prisma.$executeRawUnsafe"]',
      '["kind","sink","re.compile"]',
      '["kind","sink","requestAsync"]',
      '["kind","sink","setContent"]',
      '["kind","sink","setHeader"]',
      '["kind","sink","sqlalchemy.text"]',
      '["kind","sink","subprocess.check_output"]',
      '["kind","sink","subprocess.getoutput"]',
      '["kind","sink","undici.request"]',
      '["kind","sink","uri"]',
      '["kind","sink","url"]',
      '["kind","sink","vm.compileFunction"]',
      '["kind","sink","whereRaw"]',
      '["kind","sink","yaml.unsafe_load"]',
      '["kind","source","Request.cookie"]',
      '["kind","source","Request.header"]',
      '["kind","source","getArgument"]',
      '["kind","source","getHeaders"]',
      '["kind","source","request.getContent"]',
      '["kind","source","request.getPayload"]',
      '["kind","source","request.get_data"]',
      '["kind","source","request.get_signed_cookie"]',
      '["kind","source","request.headers.get"]',
      '["kind","source","request.query_params.get"]',
      '["kind","source","uri"]',
      '["source","ctx.request.querystring"]',
      '["source","request.cookies"]',
      '["source","request.nextUrl.searchParams"]',
      '["source","request.raw.url"]',
    ],
    removals: [],
  },
  PR43: {
    files: 15,
    identities: 1441,
    sha256: '8acfe3a9639c219956fdc0e3bf380d1127ca414b28c374191c84474506cc907b',
    contentSHA256: 'e7748c1708d9d1f1c69090e6bdf95894744ed0e3026a42f61d624311af9e3cd9',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_cloud_security_ext3.json': '53ad3b98354d9c03ec4261fb709cacae90781473dbea5a77cbe0781463998b02',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_java_enterprise_security_ext3.json':
        'e135544e6f5a672029a34bccd3203dc59dcb8151ad8c206dde358854be35a9b1',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_js_cloud_security_ext3.json': '49b28ad57f9aa49c22d0c073c6e19ddb40d9f4ba19a4d1db9aba11da16c63288',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_python_cloud_security_ext3.json': '185776ec4ffe08c374520702a4f985c42bbcc473156f45c3db0c3d274ec2ea88',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","aiohttp.ClientSession.get"]',
      '["callee","","axios.request"]',
      '["callee","","bleach.clean"]',
      '["callee","","child_process.execFileSync"]',
      '["callee","","django.utils.html.escape"]',
      '["callee","","django.utils.safestring.mark_safe"]',
      '["callee","","entities.escapeText"]',
      '["callee","","fs.promises.unlink"]',
      '["callee","","fs.promises.writeFile"]',
      '["callee","","importlib.import_module"]',
      '["callee","","lodash.template"]',
      '["callee","","lxml.etree.fromstring"]',
      '["callee","","mako.template.Template"]',
      '["callee","","mssql.Request.batch"]',
      '["callee","","pug.render"]',
      '["callee","","reply.send"]',
      '["callee","","request.COOKIES.get"]',
      '["callee","","request.META.get"]',
      '["callee","","request.match_info.get"]',
      '["callee","","sanitizeHtml"]',
      '["callee","","shutil.rmtree"]',
      '["callee","","tarfile.TarFile.extractall"]',
      '["callee","","xml.dom.minidom.parseString"]',
      '["callee","","xml.sax.saxutils.escape"]',
      '["callee","","xss"]',
      '["callee","","zipfile.ZipFile.extractall"]',
      '["callee","*fiber.Ctx","GetReqHeaders"]',
      '["callee","*fiber.Ctx","Queries"]',
      '["callee","*http.Request","PathValue"]',
      '["callee","*net.Dialer","DialContext"]',
      '["callee","*template.Template","Parse"]',
      '["callee","echo.Context","HTMLBlob"]',
      '["callee","echo.Context","QueryParam"]',
      '["callee","html","EscapeString"]',
      '["callee","java.lang.ClassLoader","loadClass"]',
      '["callee","java.lang.reflect.Method","invoke"]',
      '["callee","java.nio.file.Files","delete"]',
      '["callee","java.nio.file.Files","readString"]',
      '["callee","javax.naming.InitialContext","lookup"]',
      '["callee","javax.naming.directory.DirContext","search"]',
      '["callee","javax.servlet.http.HttpServletRequest","getCookies"]',
      '["callee","javax.servlet.http.HttpServletRequest","getPathInfo"]',
      '["callee","javax.servlet.jsp.JspWriter","append"]',
      '["callee","javax.xml.ws.WebServiceContext","getMessageContext"]',
      '["callee","net/http","NewRequestWithContext"]',
      '["callee","org.apache.commons.text.StringEscapeUtils","escapeHtml4"]',
      '["callee","org.apache.velocity.app.VelocityEngine","mergeTemplate"]',
      '["callee","org.owasp.encoder.Encode","forHtmlContent"]',
      '["callee","org.springframework.ldap.support.LdapEncoder","filterEncode"]',
      '["callee","org.springframework.web.client.RestTemplate","getForEntity"]',
      '["callee","os","MkdirAll"]',
      '["callee","os","Open"]',
      '["callee","os","Symlink"]',
      '["callee","os","WriteFile"]',
      '["callee","regexp","Compile"]',
      '["callee","regexp","QuoteMeta"]',
      '["callee","text/template","HTMLEscapeString"]',
      '["kind","sanitizer","EscapeString"]',
      '["kind","sanitizer","HTMLEscapeString"]',
      '["kind","sanitizer","QuoteMeta"]',
      '["kind","sanitizer","bleach.clean"]',
      '["kind","sanitizer","django.utils.html.escape"]',
      '["kind","sanitizer","entities.escapeText"]',
      '["kind","sanitizer","escapeHtml4"]',
      '["kind","sanitizer","filterEncode"]',
      '["kind","sanitizer","forHtmlContent"]',
      '["kind","sanitizer","sanitizeHtml"]',
      '["kind","sanitizer","xml.sax.saxutils.escape"]',
      '["kind","sanitizer","xss"]',
      '["kind","sink","Compile"]',
      '["kind","sink","DialContext"]',
      '["kind","sink","HTMLBlob"]',
      '["kind","sink","MkdirAll"]',
      '["kind","sink","NewRequestWithContext"]',
      '["kind","sink","Open"]',
      '["kind","sink","Parse"]',
      '["kind","sink","Symlink"]',
      '["kind","sink","WriteFile"]',
      '["kind","sink","aiohttp.ClientSession.get"]',
      '["kind","sink","append"]',
      '["kind","sink","axios.request"]',
      '["kind","sink","child_process.execFileSync"]',
      '["kind","sink","delete"]',
      '["kind","sink","django.utils.safestring.mark_safe"]',
      '["kind","sink","fs.promises.unlink"]',
      '["kind","sink","fs.promises.writeFile"]',
      '["kind","sink","getForEntity"]',
      '["kind","sink","importlib.import_module"]',
      '["kind","sink","invoke"]',
      '["kind","sink","loadClass"]',
      '["kind","sink","lodash.template"]',
      '["kind","sink","lookup"]',
      '["kind","sink","lxml.etree.fromstring"]',
      '["kind","sink","mako.template.Template"]',
      '["kind","sink","mergeTemplate"]',
      '["kind","sink","mssql.Request.batch"]',
      '["kind","sink","pug.render"]',
      '["kind","sink","readString"]',
      '["kind","sink","reply.send"]',
      '["kind","sink","search"]',
      '["kind","sink","shutil.rmtree"]',
      '["kind","sink","tarfile.TarFile.extractall"]',
      '["kind","sink","xml.dom.minidom.parseString"]',
      '["kind","sink","zipfile.ZipFile.extractall"]',
      '["kind","source","GetReqHeaders"]',
      '["kind","source","PathValue"]',
      '["kind","source","Queries"]',
      '["kind","source","QueryParam"]',
      '["kind","source","getCookies"]',
      '["kind","source","getMessageContext"]',
      '["kind","source","getPathInfo"]',
      '["kind","source","request.COOKIES.get"]',
      '["kind","source","request.META.get"]',
      '["kind","source","request.match_info.get"]',
      '["source","args.input"]',
      '["source","event.data"]',
      '["source","request.payload"]',
    ],
    removals: [],
  },
  PR51: {
    files: 15,
    identities: 1444,
    sha256: 'b761f2d53532a684dcd01c6ce0bc278b49e8c162d2eb70bd8b1de51c4d55dd65',
    contentSHA256: '1cb94c7ec08831f58bfdfeac143de6f70d4fb7b87c1ef53346e7e1bfd96a648c',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_go_microservices_ext4.json': 'fcb943c6daee48faedb34aa8ac01b98be75af2cdff5f750f0f6874dfc4415844',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_java_microservices_ext4.json': 'b4323db0d6a4d782940b9a99e1dcc99064b910d2636875b2db9bfad04c99c896',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_php_enterprise_ext4.json': 'd0be82fe37a6f97de7fc84137e1e4af3d8b3deb8ae5f86e5d42d20aa22879db5',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_python_microservices_ext4.json': '2e7a00662e7ba3f2c0cadd1f3e3e086494f8c9729a8f8aeb98919050b6b013ac',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","Socket"]',
      '["callee","","chi.URLParam"]',
      '["callee","","ctx.PostBody"]',
      '["callee","","ctx.UserValue"]',
      '["callee","","django.utils.html.conditional_escape"]',
      '["callee","","esc_attr"]',
      '["callee","","esc_html"]',
      '["callee","","esc_textarea"]',
      '["callee","","gzopen"]',
      '["callee","","highlight_file"]',
      '["callee","","httpx.post"]',
      '["callee","","httpx.put"]',
      '["callee","","jinja2.Environment.from_string"]',
      '["callee","","ldap_modify"]',
      '["callee","","lxml.etree.XML"]',
      '["callee","","marshal.loads"]',
      '["callee","","nh3.clean"]',
      '["callee","","parse_ini_file"]',
      '["callee","","pg_prepare"]',
      '["callee","","pg_send_query"]',
      '["callee","","pg_send_query_params"]',
      '["callee","","print_r"]',
      '["callee","","readgzfile"]',
      '["callee","","request.args.get"]',
      '["callee","","request.form.get"]',
      '["callee","","request.getParsedBody"]',
      '["callee","","request.getQueryParam"]',
      '["callee","","request.getServerParam"]',
      '["callee","","request.get_cookie"]',
      '["callee","","sanic.response.html"]',
      '["callee","","shelve.open"]',
      '["callee","","tempfile.mktemp"]',
      '["callee","","tornado.escape.xhtml_escape"]',
      '["callee","","urllib.request.urlretrieve"]',
      '["callee","fmt","Fprint"]',
      '["callee","go/parser","ParseExpr"]',
      '["callee","html/template","HTMLEscaper"]',
      '["callee","io.vertx.core.http.HttpServerRequest","getParam"]',
      '["callee","io.vertx.ext.web.RoutingContext","getBodyAsString"]',
      '["callee","io.vertx.ext.web.RoutingContext","pathParam"]',
      '["callee","java.io.PrintWriter","format"]',
      '["callee","java.net.URLClassLoader","newInstance"]',
      '["callee","java.nio.file.Files","deleteIfExists"]',
      '["callee","java.nio.file.Files","readAttributes"]',
      '["callee","java.sql.Statement","addBatch"]',
      '["callee","java.sql.Statement","executeUpdate"]',
      '["callee","net","Dial"]',
      '["callee","org.owasp.encoder.Encode","forHtmlAttribute"]',
      '["callee","org.owasp.encoder.Encode","forHtmlUnquotedAttribute"]',
      '["callee","org.owasp.esapi.Encoder","encodeForHTMLAttribute"]',
      '["callee","org.springframework.expression.ExpressionParser","parseExpression"]',
      '["callee","org.springframework.jdbc.core.JdbcTemplate","queryForList"]',
      '["callee","os","Chdir"]',
      '["callee","os","Chmod"]',
      '["callee","os","Link"]',
      '["callee","os","Truncate"]',
      '["callee","os/exec","LookPath"]',
      '["callee","regexp","MustCompile"]',
      '["callee","strconv","Quote"]',
      '["callee","strconv","QuoteToASCII"]',
      '["kind","sanitizer","HTMLEscaper"]',
      '["kind","sanitizer","Quote"]',
      '["kind","sanitizer","QuoteToASCII"]',
      '["kind","sanitizer","django.utils.html.conditional_escape"]',
      '["kind","sanitizer","encodeForHTMLAttribute"]',
      '["kind","sanitizer","esc_attr"]',
      '["kind","sanitizer","esc_html"]',
      '["kind","sanitizer","esc_textarea"]',
      '["kind","sanitizer","forHtmlAttribute"]',
      '["kind","sanitizer","forHtmlUnquotedAttribute"]',
      '["kind","sanitizer","nh3.clean"]',
      '["kind","sanitizer","tornado.escape.xhtml_escape"]',
      '["kind","sink","Chdir"]',
      '["kind","sink","Chmod"]',
      '["kind","sink","Dial"]',
      '["kind","sink","Fprint"]',
      '["kind","sink","Link"]',
      '["kind","sink","LookPath"]',
      '["kind","sink","MustCompile"]',
      '["kind","sink","ParseExpr"]',
      '["kind","sink","Socket"]',
      '["kind","sink","Truncate"]',
      '["kind","sink","addBatch"]',
      '["kind","sink","deleteIfExists"]',
      '["kind","sink","executeUpdate"]',
      '["kind","sink","format"]',
      '["kind","sink","gzopen"]',
      '["kind","sink","highlight_file"]',
      '["kind","sink","httpx.post"]',
      '["kind","sink","httpx.put"]',
      '["kind","sink","jinja2.Environment.from_string"]',
      '["kind","sink","ldap_modify"]',
      '["kind","sink","lxml.etree.XML"]',
      '["kind","sink","marshal.loads"]',
      '["kind","sink","newInstance"]',
      '["kind","sink","parseExpression"]',
      '["kind","sink","parse_ini_file"]',
      '["kind","sink","pg_prepare"]',
      '["kind","sink","pg_send_query"]',
      '["kind","sink","pg_send_query_params"]',
      '["kind","sink","print_r"]',
      '["kind","sink","queryForList"]',
      '["kind","sink","readAttributes"]',
      '["kind","sink","readgzfile"]',
      '["kind","sink","sanic.response.html"]',
      '["kind","sink","shelve.open"]',
      '["kind","sink","tempfile.mktemp"]',
      '["kind","sink","urllib.request.urlretrieve"]',
      '["kind","source","chi.URLParam"]',
      '["kind","source","ctx.PostBody"]',
      '["kind","source","ctx.UserValue"]',
      '["kind","source","getBodyAsString"]',
      '["kind","source","getParam"]',
      '["kind","source","pathParam"]',
      '["kind","source","request.args.get"]',
      '["kind","source","request.form.get"]',
      '["kind","source","request.getParsedBody"]',
      '["kind","source","request.getQueryParam"]',
      '["kind","source","request.getServerParam"]',
      '["kind","source","request.get_cookie"]',
    ],
    removals: [],
  },
  PR55: {
    files: 15,
    identities: 1441,
    sha256: '8dd0549ae11244a2fb0dae17cc508d59ae27627bf7d69cd40e77acd07ad40fb7',
    contentSHA256: 'bc0f5d6e94a4e32fee2a7e727d5c23e544299851a14e3560ddd7eacb97ba458e',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_cloudnative_ext5.json': '44b046bd6574314a1fa759cde368f6187042ff55df8828e7e554ede5936ca63c',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_java_cloudnative_ext5.json': '3a42a9effa3f4d7bc908a93e5874f2d6215a891678d1a919098be788f296908e',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_js_cloudnative_ext5.json': '2c640f4da261034d9e8b2f293cbfeeacd742e23490d69bbbb1c6f81cd9b335c6',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_python_cloudnative_ext5.json': '8423f46f7f1f410b94dadcc35b51abe17b40b5138db66cfe60a74de3af0f04a1',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","args.Peek"]',
      '["callee","","axios.delete"]',
      '["callee","","axios.put"]',
      '["callee","","django.utils.html.json_script"]',
      '["callee","","entities.encodeHTML"]',
      '["callee","","entities.encodeXML"]',
      '["callee","","fs.promises.access"]',
      '["callee","","fs.promises.copyFile"]',
      '["callee","","fs.promises.mkdir"]',
      '["callee","","fs.promises.rename"]',
      '["callee","","fs.promises.rm"]',
      '["callee","","h3.send"]',
      '["callee","","he.escape"]',
      '["callee","","header.PeekCookie"]',
      '["callee","","httpx.delete"]',
      '["callee","","httpx.patch"]',
      '["callee","","lxml.etree.parse"]',
      '["callee","","markupsafe.Markup.escape"]',
      '["callee","","os.rmdir"]',
      '["callee","","os.unlink"]',
      '["callee","","regex.compile"]',
      '["callee","","request.get_body_argument"]',
      '["callee","","request.get_header"]',
      '["callee","","request.get_query_argument"]',
      '["callee","","requests.request"]',
      '["callee","","shutil.copyfile"]',
      '["callee","","starlette.responses.HTMLResponse"]',
      '["callee","","undici.fetch"]',
      '["callee","","uri.LastPathSegment"]',
      '["callee","","xml.sax.saxutils.quoteattr"]',
      '["callee","go/parser","ParseExprFrom"]',
      '["callee","jakarta.servlet.http.HttpServletRequest","getQueryString"]',
      '["callee","jakarta.servlet.http.HttpServletRequest","getRequestURI"]',
      '["callee","jakarta.servlet.http.HttpServletRequest","getServletPath"]',
      '["callee","java.nio.file.Files","createDirectories"]',
      '["callee","java.nio.file.Files","createDirectory"]',
      '["callee","java.nio.file.Files","newInputStream"]',
      '["callee","java.nio.file.Files","newOutputStream"]',
      '["callee","java.sql.Statement","executeLargeUpdate"]',
      '["callee","javax.naming.Context","lookupLink"]',
      '["callee","net","Listen"]',
      '["callee","net/http","Redirect"]',
      '["callee","org.springframework.http.ResponseEntity.BodyBuilder","body"]',
      '["callee","org.springframework.web.client.RestTemplate","exchange"]',
      '["callee","org.springframework.web.client.RestTemplate","postForObject"]',
      '["callee","org.springframework.web.util.HtmlUtils","htmlEscapeDecimal"]',
      '["callee","org.springframework.web.util.HtmlUtils","htmlEscapeHex"]',
      '["callee","org.unbescape.html.HtmlEscape","escapeHtml5"]',
      '["callee","os","Chown"]',
      '["callee","os","Lchown"]',
      '["callee","os","Lstat"]',
      '["callee","os","Mkdir"]',
      '["callee","os","Readlink"]',
      '["callee","regexp","MatchString"]',
      '["callee","strconv","QuoteRune"]',
      '["callee","strconv","QuoteRuneToASCII"]',
      '["callee","strconv","QuoteToGraphic"]',
      '["kind","sanitizer","QuoteRune"]',
      '["kind","sanitizer","QuoteRuneToASCII"]',
      '["kind","sanitizer","QuoteToGraphic"]',
      '["kind","sanitizer","django.utils.html.json_script"]',
      '["kind","sanitizer","entities.encodeHTML"]',
      '["kind","sanitizer","entities.encodeXML"]',
      '["kind","sanitizer","escapeHtml5"]',
      '["kind","sanitizer","he.escape"]',
      '["kind","sanitizer","htmlEscapeDecimal"]',
      '["kind","sanitizer","htmlEscapeHex"]',
      '["kind","sanitizer","markupsafe.Markup.escape"]',
      '["kind","sanitizer","xml.sax.saxutils.quoteattr"]',
      '["kind","sink","Chown"]',
      '["kind","sink","Lchown"]',
      '["kind","sink","Listen"]',
      '["kind","sink","Lstat"]',
      '["kind","sink","MatchString"]',
      '["kind","sink","Mkdir"]',
      '["kind","sink","ParseExprFrom"]',
      '["kind","sink","Readlink"]',
      '["kind","sink","Redirect"]',
      '["kind","sink","axios.delete"]',
      '["kind","sink","axios.put"]',
      '["kind","sink","body"]',
      '["kind","sink","createDirectories"]',
      '["kind","sink","createDirectory"]',
      '["kind","sink","exchange"]',
      '["kind","sink","executeLargeUpdate"]',
      '["kind","sink","fs.promises.access"]',
      '["kind","sink","fs.promises.copyFile"]',
      '["kind","sink","fs.promises.mkdir"]',
      '["kind","sink","fs.promises.rename"]',
      '["kind","sink","fs.promises.rm"]',
      '["kind","sink","h3.send"]',
      '["kind","sink","httpx.delete"]',
      '["kind","sink","httpx.patch"]',
      '["kind","sink","lookupLink"]',
      '["kind","sink","lxml.etree.parse"]',
      '["kind","sink","newInputStream"]',
      '["kind","sink","newOutputStream"]',
      '["kind","sink","os.rmdir"]',
      '["kind","sink","os.unlink"]',
      '["kind","sink","postForObject"]',
      '["kind","sink","regex.compile"]',
      '["kind","sink","requests.request"]',
      '["kind","sink","shutil.copyfile"]',
      '["kind","sink","starlette.responses.HTMLResponse"]',
      '["kind","sink","undici.fetch"]',
      '["kind","source","args.Peek"]',
      '["kind","source","getQueryString"]',
      '["kind","source","getRequestURI"]',
      '["kind","source","getServletPath"]',
      '["kind","source","header.PeekCookie"]',
      '["kind","source","request.get_body_argument"]',
      '["kind","source","request.get_header"]',
      '["kind","source","request.get_query_argument"]',
      '["kind","source","uri.LastPathSegment"]',
      '["source","event.rawPath"]',
      '["source","event.rawQueryString"]',
      '["source","event.requestContext.http.path"]',
    ],
    removals: [],
  },
  PR63: {
    files: 13,
    identities: 1432,
    sha256: '209958414307b549b16eeec96ab82016cf56adbfe8908b7092857b1cb48f62c8',
    contentSHA256: 'ecba6553a072c65b4e8322ca75cda86a8e8c7fbe0a5a5fba7263a7a57fdb2b1c',
    fileHashes: {
      'rule_config_demo_with_entrypoints.json': '5c396a9a728799d3965efadb397ca5fa4b7d6f7aa092b965f34e5e687b3953ef',
      'rule_config_go.json': 'eed5d36fe401980d8637bbab84452bca824c033988d9f9f7696fcdc2973c4ce0',
      'rule_config_go_cli.json': 'f7bf8610e99e01dd08cc39c9903dd8007f419bde8f478761cf408f8eeeafb34b',
      'rule_config_go_for_real_sinks.json': '8924fc595564fd2f4dbf8cfb5d5ffb4a0673b19a061a1cbc8c4a7bb6f8558cf0',
      'rule_config_java.json': '6edbca9842bb25ff702eade9bc351b60b026abf88c9282def3a5cf5b7f3235cd',
      'rule_config_js.json': 'b6829a16cf00e9bee042de9b07f2380645bcbbd54760f4c8db6037c27fd2ea9b',
      'rule_config_js_node_server_ext8.json': '17262f715584e319f2b163c3274e7feae1a78107a3b130a9cae6e3d393e31eb9',
      'rule_config_js_web_data_ext8.json': 'b91248066ce2184c5a91e5941d71610b2b244b71d184c556fcb8d6f425abae01',
      'rule_config_nodejs_cli.json': 'a7448272233a067dec4bad3aad4743041b5ebc6f4824276cdf9b09d8504563fe',
      'rule_config_php.json': '599e6768c949e465c32ea39a960219cac6ae438540b0882bc747cb9fb8153aa1',
      'rule_config_python.json': '410ade9a71f419c56cb2e85fc38929bdb7807eaf0804161d007762caad4cdb2b',
      'rule_config_sanitizer_for_java_example.json': '420cd9b0ac61ddaf5bd1a3bf81609a9dbd28dc43a7755301f2604d449208231f',
      'rule_config_test.json': '6f215636d58b61a1c9f17bd74c0e003c1d0af4910b5abc66d694d7d2935a782b',
    },
    additions: [
      '["callee","","Bun.escapeHTML"]',
      '["callee","","Handlebars.escapeExpression"]',
      '["callee","","Handlebars.precompile"]',
      '["callee","","Mustache.escape"]',
      '["callee","","Mustache.render"]',
      '["callee","","Prisma.raw"]',
      '["callee","","User.aggregate"]',
      '["callee","","User.find"]',
      '["callee","","child_process.execFile"]',
      '["callee","","child_process.fork"]',
      '["callee","","dataSource.query"]',
      '["callee","","dns.lookup"]',
      '["callee","","dns.resolve4"]',
      '["callee","","document.writeln"]',
      '["callee","","ejs.compile"]',
      '["callee","","element.insertAdjacentHTML"]',
      '["callee","","entities.escapeUTF8"]',
      '["callee","","fs.createWriteStream"]',
      '["callee","","fs.open"]',
      '["callee","","fs.opendir"]',
      '["callee","","fs.readdir"]',
      '["callee","","fs.stat"]',
      '["callee","","fs.watch"]',
      '["callee","","h.response"]',
      '["callee","","htmlEntities.encode"]',
      '["callee","","htmlEscaper.escape"]',
      '["callee","","knex.havingRaw"]',
      '["callee","","knex.orderByRaw"]',
      '["callee","","knex.whereRaw"]',
      '["callee","","lodash.escape"]',
      '["callee","","mongoose.sanitizeFilter"]',
      '["callee","","net.connect"]',
      '["callee","","net.createConnection"]',
      '["callee","","path.posix.basename"]',
      '["callee","","path.win32.basename"]',
      '["callee","","pug.compile"]',
      '["callee","","range.createContextualFragment"]',
      '["callee","","redis.eval"]',
      '["callee","","redis.sendCommand"]',
      '["callee","","repository.query"]',
      '["callee","","response.end"]',
      '["callee","","response.write"]',
      '["callee","","sequelize.escape"]',
      '["callee","","sequelize.literal"]',
      '["callee","","sqlstring.escape"]',
      '["callee","","tls.connect"]',
      '["callee","","vm.Script"]',
      '["callee","","worker_threads.Worker"]',
      '["kind","sanitizer","Bun.escapeHTML"]',
      '["kind","sanitizer","Handlebars.escapeExpression"]',
      '["kind","sanitizer","Mustache.escape"]',
      '["kind","sanitizer","entities.escapeUTF8"]',
      '["kind","sanitizer","htmlEntities.encode"]',
      '["kind","sanitizer","htmlEscaper.escape"]',
      '["kind","sanitizer","lodash.escape"]',
      '["kind","sanitizer","mongoose.sanitizeFilter"]',
      '["kind","sanitizer","path.posix.basename"]',
      '["kind","sanitizer","path.win32.basename"]',
      '["kind","sanitizer","sequelize.escape"]',
      '["kind","sanitizer","sqlstring.escape"]',
      '["kind","sink","Handlebars.precompile"]',
      '["kind","sink","Mustache.render"]',
      '["kind","sink","Prisma.raw"]',
      '["kind","sink","User.aggregate"]',
      '["kind","sink","User.find"]',
      '["kind","sink","child_process.execFile"]',
      '["kind","sink","child_process.fork"]',
      '["kind","sink","dataSource.query"]',
      '["kind","sink","dns.lookup"]',
      '["kind","sink","dns.resolve4"]',
      '["kind","sink","document.writeln"]',
      '["kind","sink","ejs.compile"]',
      '["kind","sink","element.insertAdjacentHTML"]',
      '["kind","sink","fs.createWriteStream"]',
      '["kind","sink","fs.open"]',
      '["kind","sink","fs.opendir"]',
      '["kind","sink","fs.readdir"]',
      '["kind","sink","fs.stat"]',
      '["kind","sink","fs.watch"]',
      '["kind","sink","h.response"]',
      '["kind","sink","knex.havingRaw"]',
      '["kind","sink","knex.orderByRaw"]',
      '["kind","sink","knex.whereRaw"]',
      '["kind","sink","net.connect"]',
      '["kind","sink","net.createConnection"]',
      '["kind","sink","pug.compile"]',
      '["kind","sink","range.createContextualFragment"]',
      '["kind","sink","redis.eval"]',
      '["kind","sink","redis.sendCommand"]',
      '["kind","sink","repository.query"]',
      '["kind","sink","response.end"]',
      '["kind","sink","response.write"]',
      '["kind","sink","sequelize.literal"]',
      '["kind","sink","tls.connect"]',
      '["kind","sink","vm.Script"]',
      '["kind","sink","worker_threads.Worker"]',
      '["source","ctx.request.rawBody"]',
      '["source","document.URL"]',
      '["source","document.referrer"]',
      '["source","message.data"]',
      '["source","operation.variables"]',
      '["source","req.hostname"]',
      '["source","req.originalUrl"]',
      '["source","request.info.host"]',
      '["source","request.info.referrer"]',
      '["source","request.raw.headers"]',
      '["source","resolveInfo.variableValues"]',
      '["source","window.location.href"]',
    ],
    removals: [],
  },
}

function digest(values: Iterable<string>): string {
  return createHash('sha256')
    .update([...new Set(values)].sort().join('\n'))
    .digest('hex')
}

function readPacks(file: string): Pack[] {
  const data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''))
  return Array.isArray(data) ? data : [data]
}

function packPath(name: PackName): string {
  return path.join(root, `resource/example-rule-config/rule_config_js_${name}_ext11.json`)
}

// Visit every selector-bearing rule in every language, including nested groups.
function entries(pack: Pack): { kind: Kind; rule: Rule }[] {
  function flatten(group: unknown): Rule[] {
    if (Array.isArray(group)) return group.flatMap(flatten)
    if (!group || typeof group !== 'object') return []
    if ('fsig' in group || 'path' in group) return [group as Rule]
    return Object.values(group).flatMap(flatten)
  }
  return (['source', 'sink', 'sanitizer'] as Kind[]).flatMap((kind) =>
    flatten(kind === 'source' ? pack.sources : kind === 'sink' ? pack.sinks : pack.sanitizers).map((rule) => ({
      kind,
      rule,
    }))
  )
}

// JSON tuple encoding avoids delimiter ambiguity (for example, node: URLs).
// The callee projection includes the empty/default receiver and crosses kinds.
// Checker, language, attribute, arguments and scopes never weaken deduplication.
function identities(kind: Kind, rule: Rule): string[] {
  return [
    ...(rule.fsig
      ? [JSON.stringify(['kind', kind, rule.fsig]), JSON.stringify(['callee', rule.calleeType ?? '', rule.fsig])]
      : []),
    ...(kind === 'source' && rule.path ? [JSON.stringify(['source', rule.path])] : []),
  ]
}

function referenceInventory(readLive = true) {
  const prior = new Set<string>()
  const available = new Set<string>()
  const audit: ReferenceAudit[] = []
  const snapshots = new Map<string, Set<string>>()
  for (const [label, snapshot] of Object.entries(referenceSnapshots)) {
    const removed = new Set(snapshot.removals)
    const keys = new Set([...baselineSnapshot.filter((key) => !removed.has(key)), ...snapshot.additions])
    assert.strictEqual(keys.size, snapshot.identities, `${label}: incomplete portable inventory`)
    assert.strictEqual(digest(keys), snapshot.sha256, `${label}: portable inventory checksum`)
    assert.strictEqual(Object.keys(snapshot.fileHashes).length, snapshot.files, `${label}: incomplete file manifest`)
    assert.strictEqual(
      digest(Object.entries(snapshot.fileHashes).map(([name, sha]) => `${name}:${sha}`)),
      snapshot.contentSHA256
    )
    snapshots.set(label, keys)
    for (const key of keys) prior.add(key)
  }
  function inspect(label: string, files: { name: string; text: string }[]) {
    assert.ok(files.length > 0, `${label}: empty live reference`)
    const keys = new Set<string>()
    const fileHashes = new Map<string, string>()
    for (const file of files) {
      const text = file.text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
      const parsed = JSON.parse(text)
      for (const pack of Array.isArray(parsed) ? parsed : [parsed])
        for (const { kind, rule } of entries(pack)) for (const key of identities(kind, rule)) keys.add(key)
      fileHashes.set(file.name, createHash('sha256').update(text).digest('hex'))
    }
    for (const key of snapshots.get(label) || [])
      assert.ok(keys.has(key), `${label}: live reference lost snapshot selector ${key}`)
    for (const file of Object.keys(referenceSnapshots[label]?.fileHashes || {}))
      assert.ok(fileHashes.has(file), `${label}: missing ${file}`)
    for (const key of keys) prior.add(key)
    available.add(label)
    const contentSHA256 = digest([...fileHashes].map(([name, sha]) => `${name}:${sha}`))
    const row: ReferenceAudit = {
      reference: label,
      mode: 'live',
      files: files.length,
      identities: keys.size,
      inventorySHA256: digest(keys),
      contentSHA256,
      matchesSnapshotContent: contentSHA256 === referenceSnapshots[label]?.contentSHA256,
    }
    if (label === 'PR4')
      assert.strictEqual(row.contentSHA256, referenceSnapshots.PR4.contentSHA256, 'immutable PR4 content changed')
    audit.push(row)
  }
  function inspectDirectory(label: string, directory: string, explicit = false) {
    if (explicit) assert.ok(fs.existsSync(directory), `missing explicitly configured ${label}: ${directory}`)
    if (!fs.existsSync(directory)) return
    const ownFiles = new Set(packNames.map((name) => path.basename(packPath(name))))
    inspect(
      label,
      fs
        .readdirSync(directory)
        .filter((name) => name.endsWith('.json') && (label !== 'checkout' || !ownFiles.has(name)))
        .sort()
        .map((name) => ({ name, text: fs.readFileSync(path.join(directory, name), 'utf8') }))
    )
  }
  if (readLive) {
    inspectDirectory('checkout', path.join(root, 'resource/example-rule-config'))
    const track = process.env.YASA_PR66_REFERENCE_ROOT || path.resolve(root, '../..')
    for (const [label, env, relative] of [
      ['baseline', 'YASA_BASELINE_ROOT', 'worktrees/baseline'],
      ['PR29', 'YASA_PR29_ROOT', 'worktrees-wave12/pr29'],
      ['PR36', 'YASA_PR36_ROOT', 'worktrees-wave14/pr36'],
      ['PR43', 'YASA_PR43_ROOT', 'worktrees-wave16/pr43'],
      ['PR51', 'YASA_PR51_ROOT', 'worktrees-wave18/pr51'],
      ['PR55', 'YASA_PR55_ROOT', 'worktrees-wave19/pr55'],
      ['PR63', 'YASA_PR63_ROOT', 'worktrees-wave20/pr63'],
    ])
      inspectDirectory(
        label,
        path.join(process.env[env] || path.join(track, relative), 'resource/example-rule-config'),
        !!process.env[env]
      )
    const tree = spawnSync('git', ['ls-tree', '-r', '--name-only', '1ca2046', 'resource/example-rule-config'], {
      cwd: root,
      encoding: 'utf8',
    })
    if (tree.status === 0) {
      const files = tree.stdout
        .trim()
        .split(/\r?\n/)
        .filter((name) => name.endsWith('.json'))
        .map((name) => {
          const result = spawnSync('git', ['show', `1ca2046:${name}`], {
            cwd: root,
            encoding: 'utf8',
            maxBuffer: 4 * 1024 * 1024,
          })
          assert.ifError(result.error)
          assert.strictEqual(result.status, 0, result.stderr)
          return { name: path.posix.basename(name), text: result.stdout }
        })
      inspect('PR4', files)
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
  return { prior, available, audit }
}

const sources: Record<PackName, string[]> = {
  cloud_runtime: [
    'event.pathParameters',
    'cloudEvent.data',
    'context.bindingData',
    'socket.handshake.auth',
    'socket.handshake.query',
    'Deno.args',
  ],
  framework_sink: [
    'nextRequest.nextUrl.pathname',
    'route.query',
    'event.params',
    'loaderArgs.params',
    'Astro.params',
    'apolloContext.connectionParams',
  ],
}
const sinks: Record<PackName, SinkCase[]> = {
  cloud_runtime: [
    {
      fsig: 's3.GetObjectCommand',
      attribute: 'NodejsCloudObjectSelection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `new s3.GetObjectCommand({ Bucket: "fixture-bucket", Key: ${v} });`,
    },
    {
      fsig: 's3.PutObjectCommand',
      attribute: 'NodejsCloudObjectWrite',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `new s3.PutObjectCommand({ Bucket: "fixture-bucket", Key: ${v}, Body: "fixture" });`,
    },
    {
      fsig: 'storage.bucket',
      attribute: 'NodejsCloudBucketSelection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `storage.bucket(${v});`,
    },
    {
      fsig: 'blobServiceClient.getContainerClient',
      attribute: 'NodejsCloudContainerSelection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `blobServiceClient.getContainerClient(${v});`,
    },
    {
      fsig: 'WebSocket',
      attribute: 'NodejsOutboundWebSocketTarget',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `new WebSocket(${v});`,
    },
    {
      fsig: 'grpc.Client',
      attribute: 'NodejsGrpcTarget',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `new grpc.Client(${v}, credentials);`,
    },
    {
      fsig: 'io.to',
      attribute: 'NodejsSocketRoomSelection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `io.to(${v});`,
    },
    {
      fsig: 'electron.shell.openExternal',
      attribute: 'NodejsExternalNavigation',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `electron.shell.openExternal(${v});`,
    },
    {
      fsig: 'webContents.loadURL',
      attribute: 'NodejsEmbeddedNavigation',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `webContents.loadURL(${v});`,
    },
    {
      fsig: 'webContents.executeJavaScript',
      attribute: 'NodejsCodeInjection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `webContents.executeJavaScript(${v});`,
    },
    {
      fsig: 'page.goto',
      attribute: 'NodejsBrowserNavigation',
      args: ['0'],
      sanitizerIds: ['ext11.cloud.url-component', 'ext11.cloud.url-query'],
      call: (v) => `page.goto(${v});`,
    },
    {
      fsig: 'page.setContent',
      attribute: 'NodejsHTMLContent',
      args: ['0'],
      sanitizerIds: ['ext11.cloud.entities-text', 'ext11.cloud.html-attribute'],
      call: (v) => `page.setContent(${v});`,
    },
    {
      fsig: 'page.evaluate',
      attribute: 'NodejsCodeInjection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `page.evaluate(${v});`,
    },
    {
      fsig: 'http2.connect',
      attribute: 'NodejsHttp2Target',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `http2.connect(${v});`,
    },
    {
      fsig: 'http2stream.end',
      attribute: 'NodejsHTMLContent',
      args: ['0'],
      sanitizerIds: ['ext11.cloud.entities-text', 'ext11.cloud.html-attribute'],
      call: (v) => `http2stream.end(${v});`,
    },
    {
      fsig: 'inspector.open',
      attribute: 'NodejsInspectorBinding',
      args: ['1'],
      sanitizerIds: [],
      call: (v) => `inspector.open(9229, ${v}, false);`,
    },
    {
      fsig: 'cluster.setupPrimary',
      attribute: 'NodejsClusterModuleSelection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `cluster.setupPrimary({ exec: ${v} });`,
    },
    {
      fsig: 'console.warn',
      attribute: 'NodejsTerminalControlOutput',
      args: ['0'],
      sanitizerIds: ['ext11.cloud.vt-controls', 'ext11.cloud.low-controls'],
      call: (v) => `console.warn(${v});`,
    },
  ],
  framework_sink: [
    {
      fsig: 'NextResponse.rewrite',
      attribute: 'NodejsRewriteTarget',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `NextResponse.rewrite(${v});`,
    },
    {
      fsig: 'navigateTo',
      attribute: 'NodejsRedirectTarget',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `navigateTo(${v});`,
    },
    {
      fsig: 'remix.redirect',
      attribute: 'NodejsRedirectTarget',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `remix.redirect(${v});`,
    },
    {
      fsig: 'Astro.redirect',
      attribute: 'NodejsRedirectTarget',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `Astro.redirect(${v});`,
    },
    {
      fsig: 'mikroConnection.execute',
      attribute: 'NodejsMySQLRawQuery',
      args: ['0'],
      sanitizerIds: ['ext11.framework.mysql-identifier', 'ext11.framework.sql-integer'],
      call: (v) => `mikroConnection.execute(${v});`,
    },
    {
      fsig: 'drizzle.sql.raw',
      attribute: 'NodejsMySQLRawQuery',
      args: ['0'],
      sanitizerIds: ['ext11.framework.mysql-identifier', 'ext11.framework.sql-integer'],
      call: (v) => `drizzle.sql.raw(${v});`,
    },
    {
      fsig: 'postgresClient.unsafe',
      attribute: 'NodejsPostgresRawQuery',
      args: ['0'],
      sanitizerIds: ['ext11.framework.pg-identifier', 'ext11.framework.pg-literal'],
      call: (v) => `postgresClient.unsafe(${v});`,
    },
    {
      fsig: 'elastic.search',
      attribute: 'NodejsSearchQueryString',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `elastic.search({ query: { query_string: { query: ${v} } } });`,
    },
    {
      fsig: 'clickhouse.query',
      attribute: 'NodejsClickHouseRawQuery',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `clickhouse.query({ query: ${v} });`,
    },
    {
      fsig: 'ioredis.call',
      attribute: 'NodejsRedisCommandSelection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `ioredis.call(${v});`,
    },
    {
      fsig: 'ioredis.defineCommand',
      attribute: 'NodejsRedisScriptInjection',
      args: ['1'],
      sanitizerIds: [],
      call: (v) => `ioredis.defineCommand("fixtureCommand", { numberOfKeys: 0, lua: ${v} });`,
    },
    {
      fsig: 'nunjucks.compile',
      attribute: 'NodejsTemplateInjection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `nunjucks.compile(${v});`,
    },
    {
      fsig: 'eta.renderString',
      attribute: 'NodejsTemplateInjection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `eta.renderString(${v}, {});`,
    },
    {
      fsig: 'liquid.parseAndRender',
      attribute: 'NodejsTemplateInjection',
      args: ['0'],
      sanitizerIds: [],
      call: (v) => `liquid.parseAndRender(${v}, {});`,
    },
    {
      fsig: 'element.setHTMLUnsafe',
      attribute: 'NodejsHTMLContent',
      args: ['0'],
      sanitizerIds: ['ext11.framework.xss-text', 'ext11.framework.nunjucks-text'],
      call: (v) => `element.setHTMLUnsafe(${v});`,
    },
    {
      fsig: 'shadowRoot.setHTMLUnsafe',
      attribute: 'NodejsHTMLContent',
      args: ['0'],
      sanitizerIds: ['ext11.framework.xss-text', 'ext11.framework.nunjucks-text'],
      call: (v) => `shadowRoot.setHTMLUnsafe(${v});`,
    },
    {
      fsig: 'Document.parseHTMLUnsafe',
      attribute: 'NodejsHTMLContent',
      args: ['0'],
      sanitizerIds: ['ext11.framework.xss-text', 'ext11.framework.nunjucks-text'],
      call: (v) => `Document.parseHTMLUnsafe(${v});`,
    },
    {
      fsig: 'domParser.parseFromString',
      attribute: 'NodejsHTMLContent',
      args: ['0'],
      sanitizerIds: ['ext11.framework.xss-text', 'ext11.framework.nunjucks-text'],
      call: (v) => `domParser.parseFromString(${v}, "text/html");`,
    },
  ],
}
const sanitizers: Record<PackName, SanitizerCase[]> = {
  cloud_runtime: [
    {
      id: 'ext11.cloud.url-component',
      fsig: 'querystring.escape',
      sink: 10,
      wrongSink: 9,
      contextualValue: (v) => `"https://example.invalid/?q=" + ${v}`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.cloud.url-query',
      fsig: 'querystring.stringify',
      sink: 10,
      wrongSink: 9,
      contextualValue: (v) => `"https://example.invalid/?" + ${v}`,
      inputValue: (v) => `{ q: ${v} }`,
    },
    {
      id: 'ext11.cloud.entities-text',
      fsig: 'entities.encodeNonAsciiHTML',
      sink: 11,
      wrongSink: 9,
      contextualValue: (v) => `${v}`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.cloud.html-attribute',
      fsig: 'xss.escapeAttrValue',
      sink: 11,
      wrongSink: 9,
      contextualValue: (v) => `'<div title="' + ${v} + '"></div>'`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.cloud.vt-controls',
      fsig: 'util.stripVTControlCharacters',
      sink: 17,
      wrongSink: 9,
      contextualValue: (v) => `${v}`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.cloud.low-controls',
      fsig: 'validator.stripLow',
      sink: 17,
      wrongSink: 9,
      contextualValue: (v) => `${v}`,
      inputValue: (v) => `${v}`,
    },
  ],
  framework_sink: [
    {
      id: 'ext11.framework.xss-text',
      fsig: 'xss.escapeHtml',
      sink: 14,
      wrongSink: 11,
      contextualValue: (v) => `${v}`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.framework.nunjucks-text',
      fsig: 'nunjucks.lib.escape',
      sink: 14,
      wrongSink: 11,
      contextualValue: (v) => `${v}`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.framework.mysql-identifier',
      fsig: 'sqlstring.escapeId',
      sink: 4,
      wrongSink: 6,
      contextualValue: (v) => `"SELECT " + ${v} + " FROM fixture_table"`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.framework.pg-identifier',
      fsig: 'pgFormat.ident',
      sink: 6,
      wrongSink: 4,
      contextualValue: (v) => `"SELECT " + ${v} + " FROM fixture_table"`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.framework.pg-literal',
      fsig: 'pgFormat.literal',
      sink: 6,
      wrongSink: 4,
      contextualValue: (v) => `"SELECT " + ${v}`,
      inputValue: (v) => `${v}`,
    },
    {
      id: 'ext11.framework.sql-integer',
      fsig: 'lodash.toSafeInteger',
      sink: 4,
      wrongSink: 14,
      contextualValue: (v) => `"SELECT " + ${v}`,
      inputValue: (v) => `${v}`,
    },
  ],
}

function cases(name: PackName): FixtureCase[] {
  const result: FixtureCase[] = []
  const call = (index: number, value: string) => `${sinks[name][index].call(value)} // PR66_SINK`
  for (const [sourceIndex, source] of sources[name].entries())
    for (const [sinkIndex] of sinks[name].entries())
      result.push({
        name: `raw_s${sourceIndex + 1}_k${sinkIndex + 1}`,
        source,
        sink: sinkIndex,
        body: `const input = ${source}; // PR66_SOURCE\n${call(sinkIndex, 'input')}`,
      })
  for (const [index] of sinks[name].entries())
    result.push({
      name: `clean_sink_${index + 1}`,
      source: sources[name][index % 6],
      sink: index,
      clean: true,
      body: `const unrelated = ${sources[name][index % 6]}; // PR66_SOURCE\n${call(index, '"fixed-example"')}`,
    })
  for (const [index, sanitizer] of sanitizers[name].entries()) {
    const source = sources[name][index]
    const prefix = `const input = ${source}; // PR66_SOURCE\n`
    const contextual = sanitizer.contextualValue?.('filtered') || 'filtered'
    const sanitizerInput = sanitizer.inputValue?.('input') || 'input'
    const cleanInput = sanitizer.inputValue?.('"fixed-example"') || '"fixed-example"'
    result.push(
      {
        name: `return_${index + 1}`,
        source,
        sink: sanitizer.sink,
        sanitizer,
        body: `${prefix}const filtered = ${sanitizer.fsig}(${sanitizerInput}); // PR66_SANITIZER\n${call(sanitizer.sink, contextual)}`,
      },
      {
        name: `wrong_context_${index + 1}`,
        source,
        sink: sanitizer.wrongSink,
        body: `${prefix}const filtered = ${sanitizer.fsig}(${sanitizerInput});\n${call(sanitizer.wrongSink, 'filtered')}`,
      },
      {
        name: `discarded_return_${index + 1}`,
        source,
        sink: sanitizer.sink,
        body: `${prefix}${sanitizer.fsig}(${sanitizerInput});\n${call(sanitizer.sink, 'input')}`,
      },
      {
        name: `wrong_arity_${index + 1}`,
        source,
        sink: sanitizer.sink,
        body: `${prefix}const filtered = ${sanitizer.fsig}(${sanitizerInput}, "extra");\n${call(sanitizer.sink, contextual)}`,
      },
      {
        name: `clean_return_${index + 1}`,
        source,
        sink: sanitizer.sink,
        clean: true,
        body: `const unrelated = ${source}; // PR66_SOURCE\nconst filtered = ${sanitizer.fsig}(${cleanInput});\n${call(sanitizer.sink, contextual)}`,
      }
    )
  }
  // Exercise real overloads with taint outside the selected sink argument.
  // Bound SQL values and Redis keys are data, rather than raw query/command text.
  const otherArgumentControls: Record<PackName, { sink: number; call: string }[]> = {
    cloud_runtime: [
      { sink: 4, call: 'new WebSocket("wss://example.invalid/", [input]);' },
      { sink: 10, call: 'page.goto("https://example.invalid/", { timeout: input });' },
      { sink: 11, call: 'page.setContent("<p>fixed-example</p>", { timeout: input });' },
      { sink: 15, call: 'inspector.open(input, "127.0.0.1", false);' },
      { sink: 8, call: 'webContents.loadURL("https://example.invalid/", { userAgent: input });' },
      { sink: 14, call: 'http2stream.end("fixed-example", input);' },
    ],
    framework_sink: [
      { sink: 4, call: 'mikroConnection.execute("SELECT ?", [input]);' },
      { sink: 6, call: 'postgresClient.unsafe("SELECT $1", [input]);' },
      { sink: 9, call: 'ioredis.call("GET", input);' },
      { sink: 10, call: 'ioredis.defineCommand(input, { numberOfKeys: 0, lua: "return 1" });' },
      { sink: 2, call: 'remix.redirect("/fixed-example", { headers: { "X-Note": input } });' },
      { sink: 0, call: 'NextResponse.rewrite("https://example.invalid/fixed", { headers: { "X-Note": input } });' },
    ],
  }
  for (const [index, control] of otherArgumentControls[name].entries()) {
    const source = sources[name][index]
    result.push({
      name: `clean_other_argument_${index + 1}`,
      source,
      sink: control.sink,
      clean: true,
      body: `const input = ${source}; // PR66_SOURCE\n${control.call} // PR66_SINK`,
    })
  }
  return result
}

function fixture(name: PackName, testCase: FixtureCase, index: number): string {
  // The legacy custom-entrypoint fallback uses substring file matching. A
  // common prefix prevents return_1 from also matching clean_return_1.
  testCase.file = `pr66_${testCase.name}.${index % 2 ? 'ts' : 'js'}`
  const typed = index % 2 ? ': any' : ''
  const cloudImports = {
    s3: '@aws-sdk/client-s3',
    WebSocket: 'ws',
    grpc: '@grpc/grpc-js',
    electron: 'electron',
    http2: 'http2',
    inspector: 'inspector',
    cluster: 'cluster',
    querystring: 'querystring',
    entities: 'entities',
    xss: 'xss',
    util: 'util',
    validator: 'validator',
  }
  const frameworkImports = {
    remix: '@remix-run/node',
    drizzle: 'drizzle-orm',
    nunjucks: 'nunjucks',
    xss: 'xss',
    sqlstring: 'sqlstring',
    pgFormat: 'pg-format',
    lodash: 'lodash',
  }
  const imports = Object.entries(name === 'cloud_runtime' ? cloudImports : frameworkImports).map(
    ([local, module]) => `const ${local} = require(${JSON.stringify(module)});`
  )
  if (name === 'framework_sink') imports.push('const NextResponse = require("next/server").NextResponse;')
  const parameters = (
    name === 'cloud_runtime'
      ? [
          'event',
          'cloudEvent',
          'context',
          'socket',
          'Deno',
          'storage',
          'blobServiceClient',
          'credentials',
          'io',
          'webContents',
          'page',
          'http2stream',
        ]
      : [
          'nextRequest',
          'route',
          'event',
          'loaderArgs',
          'Astro',
          'apolloContext',
          'navigateTo',
          'mikroConnection',
          'postgresClient',
          'elastic',
          'clickhouse',
          'ioredis',
          'eta',
          'liquid',
          'element',
          'shadowRoot',
          'Document',
          'domParser',
        ]
  )
    .map((parameter) => `${parameter}${typed}`)
    .join(', ')
  const text = `${imports.join('\n')}\nfunction run(${parameters}) {\n${testCase.body}\n}\nmodule.exports = { run };\n`
  const lines = text.split('\n')
  testCase.sourceLine = lines.findIndex((line) => line.includes('// PR66_SOURCE')) + 1
  testCase.sinkLine = lines.findIndex((line) => line.includes('// PR66_SINK')) + 1
  testCase.sanitizerLine = lines.findIndex((line) => line.includes('// PR66_SANITIZER')) + 1
  return text
}

function tags(finding: Finding): SanitizerTag[] {
  return finding.matchedSanitizerTags ? JSON.parse(finding.matchedSanitizerTags) : []
}

// These projects are inert source text: only the real analyzer reads them.
// Never execute fixtures, mock SARIF, skip missing dependencies or accept a
// dropped entrypoint. Keep all transient output in this checkout's ignored logs.
function runCLI(project: string, output: string, rules: Pack[], expectedEntries: number): ScanResult {
  fs.mkdirSync(output, { recursive: true })
  const configFile = path.join(output, 'cli.json')
  const ruleFile = path.join(output, 'rules.json')
  fs.writeFileSync(ruleFile, JSON.stringify(rules, null, 2))
  fs.writeFileSync(
    configFile,
    JSON.stringify(
      {
        language: 'javascript',
        analyzer: 'JavaScriptAnalyzer',
        checkerIds: ['taint_flow_js_input', 'sanitizer'],
        checkerPackIds: [],
        loadDefaultRule: false,
        loadExternalRule: true,
        taintTraceOutputStrategy: 'full',
        logLevel: 'error',
        logDir: path.join(output, 'logs/yasa'),
        loadContextEnvironment: false,
        saveContextEnvironment: false,
        miniSaveContextEnvironment: false,
        workerCount: 1,
      },
      null,
      2
    )
  )
  const args = [
    '--require',
    'tsx/cjs',
    path.join(root, 'src/main.ts'),
    '--configFilePath',
    configFile,
    '--ruleConfigFile',
    ruleFile,
    '--entrypointMode',
    'ONLY_CUSTOM',
    '--report',
    output,
    '--intermediate-dir',
    path.join(output, 'intermediate'),
    project,
  ]
  fs.writeFileSync(
    path.join(output, 'command.json'),
    JSON.stringify({ executable: process.execPath, args, cwd: output }, null, 2)
  )
  const started = Date.now()
  const result = spawnSync(process.execPath, args, {
    cwd: output,
    encoding: 'utf8',
    timeout: 240000,
    maxBuffer: 16 * 1024 * 1024,
    env: { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS || ''} --max-old-space-size=4096`.trim() },
  })
  const durationMs = Date.now() - started
  const transcript = `${result.stdout || ''}\n${result.stderr || ''}`
  fs.writeFileSync(path.join(output, 'cli.log'), transcript)
  assert.ifError(result.error)
  assert.strictEqual(result.signal, null, transcript.slice(-8000))
  assert.strictEqual(result.status, 0, transcript.slice(-12000))
  assert.ok(
    !/Error occurred|failed to parse|unmatched.*entrypoint|entrypoints?.*unmatched|EntryPoints are not found/i.test(
      transcript
    ),
    transcript.slice(-12000)
  )
  const diagnostics = fs
    .readFileSync(path.join(output, 'yasa-diagnostics-log.txt'), 'utf8')
    .trim()
    .split(/\r?\n/)
    .map((line) => JSON.parse(line))
  const summaries = diagnostics.filter((entry) => entry.log_key === 'scan_summary')
  assert.strictEqual(summaries.length, 1, 'missing completed scan summary')
  const summary = JSON.parse(summaries[0].string3)
  assert.strictEqual(summary.entryPointCount, expectedEntries, 'CLI dropped configured fixture entrypoints')
  assert.strictEqual(summary.skippedEntryPointCount || 0, 0, 'CLI skipped entrypoints')
  const sarifFile = path.join(output, 'report.sarif')
  const sarifPresent = fs.existsSync(sarifFile)
  let findings: Finding[] = []
  if (sarifPresent) {
    const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'))
    assert.strictEqual(sarif.version, '2.1.0')
    assert.strictEqual(sarif.runs.length, 1)
    assert.ok(Array.isArray(sarif.runs[0].results))
    findings = sarif.runs[0].results
  }
  assert.strictEqual(summary.findingCount, findings.length, 'SARIF and CLI summary disagree')
  fs.writeFileSync(
    path.join(output, 'measurement.json'),
    JSON.stringify(
      { durationMs, entrypoints: expectedEntries, findings: findings.length, sarifPresent, summary },
      null,
      2
    )
  )
  return { findings, durationMs, directory: output, sarifPresent }
}

describe('Extended JS/TS enterprise RuleConfigs batch 11', function () {
  this.timeout(780000)
  let inventory: ReturnType<typeof referenceInventory>
  before(() => {
    fs.mkdirSync(artifacts, { recursive: true })
    inventory = referenceInventory()
    fs.writeFileSync(path.join(artifacts, 'dedup-live.json'), JSON.stringify(inventory.audit, null, 2))
  })

  it('contains exactly 60 rules with 108 independent projections and no internal or eight-way historical collisions', () => {
    const seen = new Set<string>()
    let count = 0
    for (const name of packNames) {
      const all = entries(readPacks(packPath(name))[0])
      assert.strictEqual(all.length, 30)
      count += all.length
      for (const { kind, rule } of all)
        for (const key of identities(kind, rule)) {
          assert.ok(!seen.has(key), `internal duplicate: ${key}`)
          assert.ok(!inventory.prior.has(key), `historical duplicate: ${key}`)
          seen.add(key)
        }
    }
    assert.strictEqual(count, 60)
    assert.strictEqual(seen.size, 108)
    assert.strictEqual(digest(seen), '05be6f32734af98e1630a18a5e6fd10bc5d5b18a8fb96f61614a149c19cf0590')
  })

  it('audits all eight references and every available live JSON, including the current checkout', () => {
    for (const label of Object.keys(referenceSnapshots))
      assert.ok(inventory.audit.some((row) => row.reference === label))
    assert.ok(inventory.available.has('checkout'))
    if (process.env.YASA_REQUIRE_ALL_REFERENCES === '1')
      for (const label of Object.keys(referenceSnapshots)) assert.ok(inventory.available.has(label), label)
  })

  it('reconstructs and verifies complete portable snapshots for all eight references without live directories or PR4 history', () => {
    const portable = referenceInventory(false)
    assert.strictEqual(portable.available.size, 0)
    assert.strictEqual(portable.audit.length, 8)
    assert.strictEqual(
      portable.audit.reduce((sum, row) => sum + row.files, 0),
      110
    )
    assert.strictEqual(portable.prior.size, 1970)
    assert.strictEqual(digest(portable.prior), '904e80182b8f8c23a28efd163936bfdb05fe70fa2fbb30b16cb566a55eea4512')
    fs.writeFileSync(path.join(artifacts, 'dedup-portable.json'), JSON.stringify(portable.audit, null, 2))
    for (const name of packNames)
      for (const { kind, rule } of entries(readPacks(packPath(name))[0]))
        for (const key of identities(kind, rule)) assert.ok(!portable.prior.has(key), `portable duplicate: ${key}`)
  })

  it('rejects signature reuse despite changed checker-independent attributes, arguments, scopes or receiver types', () => {
    const base = identities('sink', { fsig: 'prior.call', args: ['0'], attribute: 'first' })
    const altered = identities('sink', {
      fsig: 'prior.call',
      args: ['1'],
      attribute: 'second',
      calleeType: 'Other',
      scopeFunc: 'newScope',
    })
    assert.ok(base.some((key) => altered.includes(key)))
    assert.ok(
      identities('source', { fsig: 'prior.call', calleeType: 'Shared' }).some((key) =>
        identities('sanitizer', { fsig: 'prior.call', calleeType: 'Shared' }).includes(key)
      )
    )
    assert.ok(
      identities('sink', { fsig: 'prior.call' }).some((key) =>
        identities('sanitizer', { fsig: 'prior.call', calleeType: '' }).includes(key)
      )
    )
    assert.deepStrictEqual(
      identities('source', { path: 'prior.input', scopeFile: 'a' }),
      identities('source', { path: 'prior.input', scopeFile: 'b' })
    )
    assert.notDeepStrictEqual(
      identities('sink', { fsig: 'c', calleeType: 'a:b' }),
      identities('sink', { fsig: 'b:c', calleeType: 'a' })
    )
  })

  for (const name of packNames)
    describe(name, () => {
      const packs = readPacks(packPath(name))
      const pack = packs[0]
      it('uses exactly 6 property sources, 18 argument-specific sinks and 6 contextual return-value sanitizers', () => {
        assert.strictEqual(packs.length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, ['taint_flow_js_input'])
        assert.deepStrictEqual(Object.keys(pack.sources), ['TaintSource'])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.ok(Array.isArray(pack.sanitizers))
        assert.deepStrictEqual(
          [pack.sources.TaintSource.length, pack.sinks.FuncCallTaintSink.length, (pack.sanitizers as Rule[]).length],
          [6, 18, 6]
        )
        assert.deepStrictEqual(
          pack.sources.TaintSource.map((rule) => rule.path),
          sources[name]
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink.map((rule) => ({ ...rule, sanitizerIds: rule.sanitizerIds || [] })),
          sinks[name].map(({ call: _call, ...rule }) => ({ ...rule, sanitizerIds: rule.sanitizerIds || [] }))
        )
        assert.deepStrictEqual(
          (pack.sanitizers as Rule[]).map(({ id, fsig }) => ({ id, fsig })),
          sanitizers[name].map(({ id, fsig }) => ({ id, fsig }))
        )
      })

      for (const { kind, rule } of entries(pack))
        it(`validates schema and historical freshness: ${kind} ${rule.path || rule.fsig}`, () => {
          const keys =
            kind === 'source'
              ? ['path', 'scopeFile', 'scopeFunc']
              : kind === 'sink'
                ? ['fsig', 'args', 'attribute']
                : ['id', 'sanitizerType', 'sanitizerScenario', 'fsig', 'args', 'argNum']
          if (rule.sanitizerIds) keys.push('sanitizerIds')
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.ok(
            typeof (rule.fsig || rule.path) === 'string' &&
              /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/.test((rule.fsig || rule.path)!)
          )
          for (const key of identities(kind, rule)) assert.ok(!inventory.prior.has(key), key)
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(rule.args?.length && rule.args.every((arg) => /^\d+$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
          }
          if (kind === 'sink') {
            assert.ok(rule.attribute?.startsWith('Nodejs'))
            for (const id of rule.sanitizerIds || [])
              assert.strictEqual((pack.sanitizers as Rule[]).filter((san) => san.id === id).length, 1)
          }
          if (kind === 'sanitizer') {
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, returnScenario)
            assert.strictEqual(rule.argNum, 1)
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(rule.id?.startsWith(name === 'cloud_runtime' ? 'ext11.cloud.' : 'ext11.framework.'))
            const contexts = pack.sinks.FuncCallTaintSink.filter((sinkRule) =>
              sinkRule.sanitizerIds?.includes(rule.id!)
            )
            assert.ok(contexts.length > 0 && contexts.length < 18, 'sanitizer must be contextual')
            assert.strictEqual(new Set(contexts.map((context) => context.attribute)).size, 1)
          }
        })

      it('loads every rule unchanged through the production RuleConfig, Checker and SanitizerChecker loaders', () => {
        const script = `const assert = require('assert');
const fs = require('fs');
const Config = require(${JSON.stringify(path.join(root, 'src/config.ts'))});
Config.ruleConfigFile = ${JSON.stringify(packPath(name))};
Config.logDir = ${JSON.stringify(path.join(artifacts, `loader-${name}/logs/yasa`))};
Config.logLevel = 'error';
const Rules = require(${JSON.stringify(path.join(root, 'src/checker/common/rules-basic-handler.ts'))});
const Checker = require(${JSON.stringify(path.join(root, 'src/checker/common/checker.ts'))});
const SanitizerChecker = require(${JSON.stringify(path.join(root, 'src/checker/sanitizer/sanitizer-checker.ts'))});
const packs = JSON.parse(fs.readFileSync(Config.ruleConfigFile, 'utf8'));
Rules.initRules(); Rules.setPreprocessReady(true);
const checker = new Checker(undefined, 'taint_flow_js_input');
assert.deepStrictEqual(Rules.getRules(), packs);
assert.deepStrictEqual(checker.checkerRuleConfigContent, packs[0]);
assert.deepStrictEqual(SanitizerChecker.findAllSanitizers(), packs[0].sanitizers);
assert.deepStrictEqual(packs[0].sanitizers.map(s => SanitizerChecker.findSanitizerByIds([s.id])), packs[0].sanitizers.map(s => [s]));
console.log('Loaded 30 unchanged rules and all six sanitizer IDs');`
        const result = spawnSync(process.execPath, ['--require', 'tsx/cjs', '-e', script], {
          cwd: root,
          encoding: 'utf8',
          timeout: 30000,
        })
        fs.writeFileSync(path.join(artifacts, `loader-${name}.log`), `${result.stdout}\n${result.stderr}`)
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, result.stderr)
        assert.ok(result.stdout.includes('Loaded 30 unchanged rules'))
      })

      describe('real JavaScriptAnalyzer CLI: JS and TS, production and two ablations', () => {
        const matrix = cases(name)
        let production: ScanResult
        let noSources: ScanResult
        let noSanitizers: ScanResult
        before(() => {
          assert.strictEqual(matrix.length, 162)
          assert.strictEqual(matrix.filter((testCase) => testCase.clean).length, 30)
          const directory = fs.mkdtempSync(path.join(artifacts, `${name}-`))
          const project = path.join(directory, 'project')
          fs.mkdirSync(project)
          for (const [index, testCase] of matrix.entries()) {
            const text = fixture(name, testCase, index)
            fs.writeFileSync(path.join(project, testCase.file!), text)
          }
          for (const testCase of matrix)
            assert.strictEqual(
              matrix.filter((candidate) => candidate.file!.includes(testCase.file!)).length,
              1,
              `ambiguous legacy entrypoint filename: ${testCase.file}`
            )
          const configured = readPacks(packPath(name))
          configured[0].entrypoints = matrix.map((testCase) => ({ filePath: testCase.file!, functionName: 'run' }))
          fs.writeFileSync(
            path.join(directory, 'cases.json'),
            JSON.stringify(
              matrix.map(({ body: _body, sanitizer, ...testCase }) => ({ ...testCase, sanitizer: sanitizer?.id })),
              null,
              2
            )
          )
          production = runCLI(project, path.join(directory, 'production'), configured, matrix.length)
          const withoutSources = JSON.parse(JSON.stringify(configured)) as Pack[]
          withoutSources[0].sources = {}
          noSources = runCLI(project, path.join(directory, 'without-sources'), withoutSources, matrix.length)
          const withoutSanitizers = JSON.parse(JSON.stringify(configured)) as Pack[]
          withoutSanitizers[0].sanitizers = []
          noSanitizers = runCLI(project, path.join(directory, 'without-sanitizers'), withoutSanitizers, matrix.length)
          fs.writeFileSync(
            path.join(artifacts, `${name}-latest.json`),
            JSON.stringify(
              {
                directory,
                cases: matrix.length,
                javascript: matrix.filter((c) => c.file!.endsWith('.js')).length,
                typescript: matrix.filter((c) => c.file!.endsWith('.ts')).length,
                cleanControls: matrix.filter((c) => c.clean).length,
                production: {
                  count: production.findings.length,
                  durationMs: production.durationMs,
                  tagged: production.findings.filter((finding) => tags(finding).length).length,
                },
                withoutSources: { count: noSources.findings.length, durationMs: noSources.durationMs },
                withoutSanitizers: { count: noSanitizers.findings.length, durationMs: noSanitizers.durationMs },
              },
              null,
              2
            )
          )
        })

        it('completes all entrypoints and preserves exact raw SARIF counts: 138 / 0 / 132 and twelve tagged findings', () => {
          // At this base, a captured sanitizer return emits two findings, with
          // one and two copies of its evidence tag. Assert the raw output;
          // never collapse those findings or manufacture a normalized SARIF.
          assert.strictEqual(production.findings.length, 138)
          assert.deepStrictEqual(noSources.findings, [])
          assert.strictEqual(noSanitizers.findings.length, 132)
          assert.strictEqual(production.findings.filter((finding) => tags(finding).length > 0).length, 12)
          assert.ok(noSanitizers.findings.every((finding) => tags(finding).length === 0))
        })

        for (const testCase of matrix)
          it(`${testCase.name}: ${testCase.clean ? 'zero false positives' : testCase.sanitizer ? 'exact contextual return tag' : 'exact untagged source-to-sink finding'}`, () => {
            const select = (findings: Finding[]) =>
              findings.filter(
                (finding) =>
                  path.basename(
                    decodeURIComponent(finding.locations[0].physicalLocation.artifactLocation.uri).replace(/\\/g, '/')
                  ) === testCase.file
              )
            const observed = select(production.findings)
            const untagged = select(noSanitizers.findings)
            if (testCase.clean) {
              assert.deepStrictEqual(observed, [], testCase.file)
              assert.deepStrictEqual(untagged, [], testCase.file)
              return
            }
            assert.strictEqual(
              observed.length,
              testCase.sanitizer ? 2 : 1,
              `${testCase.file}: unexpected production finding multiplicity ${observed.length}`
            )
            assert.strictEqual(untagged.length, 1, `${testCase.file}: sanitizer removal changed finding count`)
            assert.deepStrictEqual(
              observed.map((finding) => tags(finding).map((tag) => tag.id)).sort((a, b) => a.length - b.length),
              testCase.sanitizer ? [[testCase.sanitizer.id], [testCase.sanitizer.id, testCase.sanitizer.id]] : [[]]
            )
            assert.deepStrictEqual(tags(untagged[0]), [])
            for (const finding of [...observed, ...untagged]) {
              const expectedSink = sinks[name][testCase.sink]
              assert.strictEqual(finding.sinkInfo.sinkRule, expectedSink.fsig)
              assert.deepStrictEqual(finding.sinkInfo.sinkAttribute, [expectedSink.attribute])
              assert.strictEqual(finding.locations[0].physicalLocation.region.startLine, testCase.sinkLine)
              const steps = finding.codeFlows
                .flatMap((flow) => flow.threadFlows)
                .flatMap((flow) => flow.locations)
                .map((step) => step.location.physicalLocation)
              assert.ok(steps.length >= 2, 'missing source-to-sink code flow')
              assert.ok(steps.every((step) => step.region.startLine > 0 && step.artifactLocation.uri))
              assert.ok(
                steps.some(
                  (step) =>
                    step.region.startLine === testCase.sourceLine &&
                    step.region.snippet?.text.includes(testCase.source.split('.').pop()!)
                ),
                `missing source location for ${testCase.file}`
              )
              assert.ok(
                steps.some(
                  (step) =>
                    step.region.startLine === testCase.sinkLine &&
                    step.region.snippet?.text.includes(expectedSink.fsig.split('.').pop()!)
                ),
                `missing sink location for ${testCase.file}`
              )
            }
            if (testCase.sanitizer) {
              for (const tag of observed.flatMap(tags)) {
                assert.strictEqual(tag.sanitizerType, 'FunctionCallSanitizer')
                assert.strictEqual(tag.sanitizerScenario, returnScenario)
                assert.strictEqual(tag.beginLine, testCase.sanitizerLine)
                assert.ok(tag.fileName.replace(/\\/g, '/').endsWith(testCase.file!))
                assert.ok(tag.codeSnippet.includes(testCase.sanitizer.fsig.split('.').pop()!))
              }
            }
          })
      })
    })
})
