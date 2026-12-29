import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { createHash } from 'crypto'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'

type Kind = 'source' | 'sink' | 'sanitizer'
type PackName = 'ai_agent' | 'storage_rpc'
type Language = 'js' | 'ts'
type Rule = {
  path?: string
  fsig?: string
  calleeType?: string
  id?: string
  args?: string[]
  argNum?: number
  attribute?: string
  sanitizerIds?: string[]
  sanitizerType?: string
  sanitizerScenario?: string
  scopeFile?: string
  scopeFunc?: string
}
type Pack = {
  checkerIds: string[]
  sources: Record<string, Rule[]>
  sinks: Record<string, Rule[]>
  sanitizers: Record<string, Rule[]> | Rule[]
  entrypoints?: { filePath: string; functionName: string }[]
}
type Inventory = {
  sources: [string, string][]
  sinks: [string, string, string[], string, string, string[]][]
  sanitizers: [string, string, number, number, string, string, string][]
  otherArguments: [number, string][]
}
type AuditRow = {
  label: string
  commit: string
  jsonFiles: number
  invalidJSON: number
  ruleConfigFiles: number
  ruleCount: number
  projections: number
  contentSHA256: string
  inventorySHA256: string
}
type PhysicalLocation = {
  artifactLocation: { uri: string }
  region: { startLine: number; startColumn?: number; endLine?: number; endColumn?: number; snippet?: { text: string } }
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
type FixtureCase = {
  name: string
  body: string
  source: string
  sink: number
  sanitizer?: number
  clean?: boolean
  file?: string
  sourceLine?: number
  sinkLine?: number
  sanitizerLine?: number
  text?: string
}
type ScanResult = { findings: Finding[]; durationMs: number; directory: string; summary: Record<string, number> }

const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr72-validation-artifacts')
const packNames: PackName[] = ['ai_agent', 'storage_rpc']
const languages: Language[] = ['js', 'ts']
const returnScenario = 'SANITIZER.FILTER_BY_FUNCTIONCALL'

// Complete, language-independent projections from every tracked baseline JSON,
// every added/modified JSON in all 70 manifest commits, and the observed PR71
// directory. Live history is discovered dynamically; this receipt is the
// portable fallback for upstream checkouts without the contest workspace.

const historicalSnapshot = {
  ...{
    manifestSHA256: 'dfa647a42f2737f86f9a3617c69ba0ba65c1449ebffdbe0221b6a95e5d07961b',
    baseCommit: 'eb812a9abfc8faf6fdb41627f3519aa7ce126201',
    manifestCommits: 70,
    rows: [
      {
        label: 'baseline',
        commit: 'eb812a9abfc8faf6fdb41627f3519aa7ce126201',
        jsonFiles: 554,
        invalidJSON: 1,
        ruleConfigFiles: 22,
        ruleCount: 1417,
        projections: 1341,
        contentSHA256: 'eae1154fe40b2bcbbb30e6ce4584d021ae01846aaa45f266de42230e7ff46a75',
        inventorySHA256: '53935a3c44983c61393271f017df37668f7800ea669748b077c22db3be187b32',
      },
      {
        label: 'PR1',
        commit: 'ed4c096797178d5770766bd29f4fde60fb2a3da9',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR2',
        commit: '4cc097e22e5ac9485b96defe219c065d54f238d7',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR3',
        commit: '4e0e8e978775f0723cf2efe89d5539c58a3a23ae',
        jsonFiles: 4,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 213,
        projections: 243,
        contentSHA256: '93c65277d3dd6c935179d6952709e2180cc633a0534a2fa04d2cbdc7de9ea0cd',
        inventorySHA256: '8760e92f8c663606aa6eba4c2c6ebbb09a75be161ee5a2dc4e969f7b917402a9',
      },
      {
        label: 'PR4',
        commit: '1ca2046aec2d39712ae30b339effbe7f3161b18d',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 27,
        projections: 58,
        contentSHA256: 'e0ef1b22c70ba585146738318998e78776dfd42f6f80d9ea71ce2d00ee291b18',
        inventorySHA256: '9d477dab86fd4c1dea1c1dc322eaa057fc9623ab9b36b94ab455655b333f50c5',
      },
      {
        label: 'PR5',
        commit: '85338611745e9afc8b095d7480c83f7412d41d3d',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR6',
        commit: '126f777c7fc2fc5223d13e0d69c03217214b7d91',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 3,
        ruleCount: 328,
        projections: 506,
        contentSHA256: '0b6f1013582d2c3dca7ba06fc46128edaed5f0c3eb40882cfe786a15fb1d364b',
        inventorySHA256: '735eb3535c6b0b04b8b17edfaf906b943688229b91dc832f036e340289899e74',
      },
      {
        label: 'PR7',
        commit: '0aa4fdd45c9e9ec90e58611f54127a4f349c6cce',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR8',
        commit: '69d7a1f4679f64df028d8f77ad2ec7c765633051',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 20,
        projections: 31,
        contentSHA256: '9bb9524c695158fca635c2f70c65cedac67429af1e8aef80cfdefe5743611144',
        inventorySHA256: 'ce41cb909971f60997e83163810102f811bd464ac029043b92f247adc3edef3d',
      },
      {
        label: 'PR9',
        commit: '57b3f00890efe8b95b273eacb197d3b977a46fce',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 32,
        projections: 70,
        contentSHA256: 'e17e366f25aab32afdb5525d11ef07b752ac4f54aced7f9f59243c7db0aa8396',
        inventorySHA256: 'bf8a5eac110ed68b8346848215169fe7665a3b39b2a6cab0a2c83c44f50e79e8',
      },
      {
        label: 'SUBAGENT-PR10',
        commit: '4fd1e6402d12eb6ad8a08a637e033165be103bd4',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 64,
        projections: 118,
        contentSHA256: '07d2c0668f6c7883c1a16ca4b5c6b809e9fee7be620d2146ffbf60fdc2d94642',
        inventorySHA256: 'd445480da2701e8b455191b7b776e53dc5e41c96f1b004714ef989f90ce26104',
      },
      {
        label: 'PR11',
        commit: '0282300ec01e5c7d55e0e6cdbfae9b47dc610f73',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 10,
        projections: 16,
        contentSHA256: '27565186a3edf4c741cefc17dbc471741f9899a9871a67c39f9bfd11413d0b0c',
        inventorySHA256: '88604f3165843ee07a4441074bae9057a7ae901763059ec8348a132e71ef996f',
      },
      {
        label: 'PR12',
        commit: 'f9e1201dd158438bb341bb1d4002dcaf9f2ce728',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 12,
        projections: 21,
        contentSHA256: 'e7ef46edbc8042114684df6b17b2d78f0e81e8c3b3d1e5e2f552bd5631aa09f2',
        inventorySHA256: '3500f962e47ca2ca3c59bc21d4ecdddfd549a86584eb206073a7268b82e77e57',
      },
      {
        label: 'PR13',
        commit: '6a9696de748f8f999f52e6f8e215feafcd6bfa65',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 27,
        projections: 48,
        contentSHA256: '742d1e70a7ca31296dd9e30c148e2a958eb7914790394c19bb170f1578b98c50',
        inventorySHA256: '6d6dde9a66adc77f721a3aebdd8458fec8916afe4ba18fa1d4deae6cf30e2b44',
      },
      {
        label: 'PR14',
        commit: 'a6b34f0aa96ab2713aca3556e233662b1bbda04e',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 33,
        projections: 52,
        contentSHA256: '31b53705fd12e97089e20751c7b7156ef155275ac60b4b4c96bd2a5cf5f7976e',
        inventorySHA256: 'c7d46e044d3973bc14dd5b188e96ee295da924e1ec81d23a6a5ddaa2f282caa9',
      },
      {
        label: 'PR15',
        commit: '4623eac52b475904614786da422fa641c468e4fb',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 24,
        projections: 37,
        contentSHA256: '690ea3ddccb49fdd0f62213f93c4e8f137fe0465059f696a575b85fd85c22129',
        inventorySHA256: '8fd7675dbe89efbce416c9b1edba5fbea4a90491eb4536ce4f570bbd690dd9cc',
      },
      {
        label: 'PR16',
        commit: 'ce15ea06242dfd554a1dca7360cd3cb37f4ed6d5',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 4,
        projections: 8,
        contentSHA256: '02b74c454719a139623e1378b1dba52d007bbf03fbd794a9d24f6807961c8e8c',
        inventorySHA256: 'c8defb99682ec1a35d8270f762f97c12c19d2b70caecf7a894b5c7c2e472ff71',
      },
      {
        label: 'PR17',
        commit: '4d8bf7665b14cd1ddde3efc1f040f6b828c69985',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR18',
        commit: 'db9c4cd6d317dbce492950344535ba52e9628360',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR19',
        commit: '9832f63f9187de9b9c48bedf6374da42535e064e',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR20',
        commit: 'a5ae9741a00dc3fdf3de43b490cd0ca456cc6b7b',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 26,
        projections: 39,
        contentSHA256: '0627c4129710383a78e6e1fbeab45361ef7334a5d6bbe361103e759773265468',
        inventorySHA256: '0193d56a7d9709fce8b17ea632908d280a4026bb9b1618184f9e1f9676bbe8ce',
      },
      {
        label: 'PR21',
        commit: '3e2d3a73cf7c7ce56d2d0f4fb8ff3ab4d38a301c',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 27,
        projections: 43,
        contentSHA256: '147a973e47d77de7a31911d099101218e9fdcb536e0f0070b8d361e0592f0768',
        inventorySHA256: '328f646ac3aba453ad8c6913a5e6d98073b5ca80291561d3310282e389f6487e',
      },
      {
        label: 'PR22',
        commit: '57bdb25d61de93eb84390a5b4b515fa36119d440',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 18,
        projections: 32,
        contentSHA256: '6ddf6236c083d9e177a6386819db3f6b490d8c7efd3a6593e6d1d77d39a2723b',
        inventorySHA256: '73f62161fcc038f222e3d52b4e525f949a37a94c00eefb478cf715adc2707418',
      },
      {
        label: 'PR23',
        commit: 'af7b544e933a1ff1605829f57df7630174cce1e8',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 26,
        projections: 30,
        contentSHA256: '82858404fcc3192fc8e02e6035803c025ff65548a4bf0bc01f445c00a947f3dd',
        inventorySHA256: '04a7c605ed621b051fbb6351a8fb2b1403f62eafbfb251650ef8e9517984b3d7',
      },
      {
        label: 'PR24',
        commit: '228169bf504654699501095161ef2a97e77a52ba',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 17,
        projections: 34,
        contentSHA256: 'fb4f1e8cfaf02636a81a4c90a38eaee3687077da49d152b85e6bacd2466aca9e',
        inventorySHA256: 'fd8630c0a4bedc7f897e1b6748bdb72db6d89a8bb7d18630af29355dd1517d0c',
      },
      {
        label: 'PR25',
        commit: '6ad80f0598849796ea505eb372a7ca4d00f009ce',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 24,
        projections: 40,
        contentSHA256: '42bfc644580989f0f3fc7eaac3d027b2d44d65c9a1998c07fc24882aca56c399',
        inventorySHA256: '65855414096130ae7d2d6e50cde3aa21270d6017fe47283adaef5a6a545339e9',
      },
      {
        label: 'PR26',
        commit: 'dfead2ac0c07b26ac388dc4976f48e1f55e2f3b0',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 26,
        projections: 43,
        contentSHA256: '2fa353ec4af4db2b6ab764c349405c9cd905eff06c676a868884445411447f58',
        inventorySHA256: '62f4bf505a07f26e44f0f54b57110997002b2392a03ac9970d638f28d302d02d',
      },
      {
        label: 'PR27',
        commit: '431db511f31da656c3c2d85a591509ad010bb6b2',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 33,
        projections: 46,
        contentSHA256: '1330040917eb9dc2c68dce99db4413c1f12e5a517ba33769de279eb57ec0dcb4',
        inventorySHA256: 'bfb9f25f27f18003a378327ecf3953dc04bf1a6f206e453a5d99266656aea42a',
      },
      {
        label: 'PR28',
        commit: '61c250483d3a3c65f5c54497e8dad09edb648cd4',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 22,
        projections: 36,
        contentSHA256: '60e9e7786e56eb8d05741af057893a3d4c2a9cc270cca6eb7f9b689a04cae20f',
        inventorySHA256: '01ff806aed94097f54686bd1cd1b57ddb2baa1247698620d96876a87a8836e1a',
      },
      {
        label: 'PR29',
        commit: '96f1544eb6a2125c09149385311c7ee0bd5a7d38',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 3,
        ruleCount: 57,
        projections: 115,
        contentSHA256: '99c2ecaadf07be3d24f7f28e2d52298662fa4a98d973e583858026dd5a116965',
        inventorySHA256: '049b61681abfc38cb6b8a5bf298f5a6c3c4e2b9a6c9b3a8d7005702a37003cad',
      },
      {
        label: 'PR30',
        commit: 'ac10bda278b137eba15bd359687251efcfb318ad',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 9,
        projections: 18,
        contentSHA256: '6d1bc14d5092e0d1b0a7affb046f1e6e803b3c6b7a09d122c68444b579e7e640',
        inventorySHA256: '6d064eefeb9a678628cd50e78ebd108e007004f8902eb0c4bfa43f15229dc074',
      },
      {
        label: 'PR31',
        commit: '6a86252a79a9ff6bb7249b32fcdd3d9c7ec8f9bd',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 17,
        projections: 28,
        contentSHA256: 'febab5f85a43b9d89f529e16edf5757aa1d79c13aeb3157802aa93e73ede3832',
        inventorySHA256: 'f00d89a7596699a2a5b0ce51dec4481a99056d26e5516924cc611839a6a956b8',
      },
      {
        label: 'PR32',
        commit: '326b99748604e73885bf48710248943a12483d70',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 28,
        projections: 44,
        contentSHA256: 'ece5dc3c260e91d1d0da80c8788ee93987cc56238702bb6d95a3de11859255ae',
        inventorySHA256: 'e3eb2fc707928c668fa05db6c595e650ff04d160c04748860df3cd5409d5be0a',
      },
      {
        label: 'PR33',
        commit: '767288bd2e9645761e9f6cece4ce30f2888c0bd6',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 8,
        projections: 16,
        contentSHA256: '9f2d90060aee3c43182b3444b73b3f150d32cabfacadc6c9cdf0186459a431b7',
        inventorySHA256: '684db126a94f8d399823764f0dc06c01a32325cb8c555c1b6021ce26da3e9f35',
      },
      {
        label: 'PR34',
        commit: '626b902a3601e62e28f39f3b4e695938a97af4e3',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 9,
        projections: 18,
        contentSHA256: 'e73c6606bc54c78b6cdffc9ff07695a468123c72bd4a1bbac26ca98d85db7d6c',
        inventorySHA256: '06a331ea95307732c2fc83e77ae68ffa657c5bb8cb1a3fbee08ad6e72c5a42d8',
      },
      {
        label: 'PR35',
        commit: 'b1e213051f840f78e94a8277ded762920117f54d',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 5,
        projections: 10,
        contentSHA256: 'fb6b4199cd411639cab80c31caad8abb57081101b23005306862e7d147281ab3',
        inventorySHA256: '21ed96988b5bd82f73e8c5e3a9a0a3689c7df09554a9009c399715c0341d9583',
      },
      {
        label: 'PR36',
        commit: 'cfba1efb52915f25ec39130e94923ca9eb53f7d3',
        jsonFiles: 4,
        invalidJSON: 0,
        ruleConfigFiles: 4,
        ruleCount: 60,
        projections: 128,
        contentSHA256: '86a6855782293f4ba3dd76cc78d2a84f88658cffc53b2a8283b2e1562fe62e8e',
        inventorySHA256: '0ff06ec1726ee9743e1ef06f9f22fad71f40e32d9a1f4168021d533d0664a097',
      },
      {
        label: 'PR37',
        commit: 'a1d2ff435f2aa2963708596363b1db467fd879e1',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 19,
        projections: 38,
        contentSHA256: 'e22fd7528e649ebefd7b385a871a91ef16e6639ab5558b7ad6cd3d309e0e1b82',
        inventorySHA256: 'fba1b694ddf15ee947fd6c34d06e7209f2ca987732b52c744ca2d3ab695ed2e5',
      },
      {
        label: 'PR38',
        commit: '8ac36879bd36e4427ed1b0e521c508d88e892aad',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 25,
        projections: 37,
        contentSHA256: '24c89c67251550e2550f9ee3d85c122c7e1726d1a1046a3005f401cae8324434',
        inventorySHA256: '0abe4b21335faeea7feb5e11d13c85dccb6e27d8b7f1b636ce24480d704f6609',
      },
      {
        label: 'PR39',
        commit: 'cbc657a57ba813b9cc2924b27559b71a2b5333c7',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 22,
        projections: 42,
        contentSHA256: '7b36d403ed3e1ec9069ced6252246319f380a65776ff6e8156e6d3cc691a1574',
        inventorySHA256: 'a1651ed02c58298ea86bd9736e5a8d9cd9fed42aa0233832bbdbe3e6f25e4d37',
      },
      {
        label: 'PR40',
        commit: 'b1b8e426bf72607c454db750947d928370afd519',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 18,
        projections: 36,
        contentSHA256: 'cecd5b6fa776caa9dcb6dbf02f794975dc0e126e74e5cc1d6e92e471836208e9',
        inventorySHA256: 'eaabd1905fe684c2b5761b6ee300e52c361d620098083bf89b2ef2ffc078fe6d',
      },
      {
        label: 'PR41',
        commit: 'c6107d28e812877ff52667110060342af0bde6c0',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 18,
        projections: 36,
        contentSHA256: '50c36f5821ec48723d201554112e5c126373282428f401ec89b0758de1f01086',
        inventorySHA256: '75568acc71520be873f79b405dfcd9ab31cea277bb02d22872f973974d0c14e1',
      },
      {
        label: 'PR42',
        commit: '54f55a7c20195addc621f7ee192a7a7217d08e34',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 11,
        projections: 22,
        contentSHA256: '171ec55d25887b4a5b87ab93cc9c615021edef18c784a398a995fa05dec6dce8',
        inventorySHA256: '314e7da4c793bcd214341d3fb263c590132290a031e1196f75556d260ff8680a',
      },
      {
        label: 'PR43',
        commit: '14802155f70075e8af67faa9b55df1daaf2065e7',
        jsonFiles: 4,
        invalidJSON: 0,
        ruleConfigFiles: 4,
        ruleCount: 60,
        projections: 129,
        contentSHA256: 'ea5497b5170b765e528ecfc390b6537a0eeed987cc77e621e790c9e03f6767de',
        inventorySHA256: '4d8f6b267628721fc60116fd20e916a2421c7376ba2dd221b642c3197c3efcb4',
      },
      {
        label: 'PR44',
        commit: 'd294c84ab6a4c6b550c4503dfae11d9b08f70eda',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 19,
        projections: 35,
        contentSHA256: 'f95aaabcbc77a15b03f1ec36bbf598a10662fa1116bbb3cbbed93082a694f70f',
        inventorySHA256: '2fa929eaa6eefe0b720f2e7b2c47a5a76854ac85d7428455f09ef17085b6381e',
      },
      {
        label: 'PR45',
        commit: '05c2b0aa8db9b2f9824feefc8535399833c65fc2',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 11,
        projections: 21,
        contentSHA256: '648c11e0fc52b9b6a959ac1e93a9cae590581ce6d5f103128f6c88c2c73674c1',
        inventorySHA256: 'f37d75ff43c5d762ce0047756b2a35ac6b64add8a41c0a7c588f871f6df2aaab',
      },
      {
        label: 'PR46',
        commit: 'e4882a79e5c8a081b7e3e60551dbcbc66c341934',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR47',
        commit: 'f87bc04ee61fe6ed9e571151eb9fec1d25578824',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR48',
        commit: '07976609aab5aba1fb2e604ef300d77170c9f327',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 30,
        projections: 46,
        contentSHA256: 'bb7769bd788525b346133d02cd4eadc4bf5bbb633eacd52e722956729d3c596a',
        inventorySHA256: 'fab7e45d22dc17a78bf8f0da99c05a0c48a4c581f1f2268492f4e7fd97d68163',
      },
      {
        label: 'PR49',
        commit: 'e2fd9cc0bb5627d82e78eb84ab1b5da47bed21c6',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 17,
        projections: 31,
        contentSHA256: '32d881a90235402400e3b48fede8652eaabd86f8c1c382362bb433406d006620',
        inventorySHA256: '9447880c27d4db7ef9c20c61ee3f87a9205c8a0ddb5e0ece4d3d156be8a34ed8',
      },
      {
        label: 'PR50',
        commit: '1f1a589b65084b0d78b8c990ac8bf0b08a2e1cb7',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 21,
        projections: 42,
        contentSHA256: '78ee3d4b50f046315f0766c9d662cefac0dbaa840af370cba653416cd9556e2f',
        inventorySHA256: '4b077c702e0fbbfe86c918b09e19a2e059743b8f4efdafcc7c6dde12e429bbe4',
      },
      {
        label: 'PR51',
        commit: '369b6d2c11d7c7461a1ed1a4f414258235faab04',
        jsonFiles: 4,
        invalidJSON: 0,
        ruleConfigFiles: 4,
        ruleCount: 60,
        projections: 132,
        contentSHA256: 'd0ad9544c41548242d7999346cf274074bc891fcc8150a2bbc8f32cb228ff367',
        inventorySHA256: '145942fd4ef551b7bbaa5266ea2f23149fad614ec9835fbce4bbed8fe943c0b5',
      },
      {
        label: 'PR52',
        commit: '805b2f65fce876c87fbc5695d86d15cf8162fd75',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 19,
        projections: 34,
        contentSHA256: 'ddb70fb5f7faadca3daa1073f50979992d7c8b3fba1f8e1ebef0a112b6dcdecf',
        inventorySHA256: '21ddff34038b4decdf38aedc8037b68ad5707faa1e82874828910debe3779ed9',
      },
      {
        label: 'PR53',
        commit: '8d522a11fa3811530dd5308d9059e361401ac43d',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR54',
        commit: '3e32da2e414e576a6dcf620747c48dd1a8c2a547',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 5,
        projections: 0,
        contentSHA256: '650591ba735040fe37a4223b3b533d1bf81c8c7341d0cc118920a0f71257a455',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR55',
        commit: '66d8ca51fd2f302622c07d87af15cd30d1a86181',
        jsonFiles: 4,
        invalidJSON: 0,
        ruleConfigFiles: 4,
        ruleCount: 60,
        projections: 129,
        contentSHA256: '3715db5b0079a73adcd232ba96a481a353878af375d1088e4ba7ff2905eb96a9',
        inventorySHA256: '96e1f6455b37e721e4b02960dcc1075375431c0cb513185499839ff97558daea',
      },
      {
        label: 'PR56',
        commit: '7ea438c41778594aad3f9eb7a77380832b380d75',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR57',
        commit: 'e1d56db2cbf458c52048db484bc305b2097b9b08',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR58',
        commit: '7f2b9d349a4a0b15b9e9c041b6f49a2ec7c289b6',
        jsonFiles: 3,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 17,
        projections: 26,
        contentSHA256: 'd3bd7d0dd3534b2697e52b1852fa12468fbbf1987263a5c5297f5dca9c2cb446',
        inventorySHA256: 'f25f183845d1986ff4a311069fea853b216685b32415619f3adc3895352dcc28',
      },
      {
        label: 'PR59',
        commit: '1a34e32914be9e9fe9864c6909403f53ddafda82',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 22,
        projections: 26,
        contentSHA256: '8f6ec64524991953d4cc672e261b1b4f7df9ac229560ab2a88ca4f10730987cc',
        inventorySHA256: 'ac04b40edeeca7acb0b8109ddec1ec8db47cfec15817d8fb3b6bbf9f8d291873',
      },
      {
        label: 'PR60',
        commit: '3b7aaabd2a9434213ca0c63b6b17599a420c79ed',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 1,
        ruleCount: 0,
        projections: 0,
        contentSHA256: '795abb870321e49d597fdc8da6fbd78a76683f7f706d07cf192e9861527379d3',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR61',
        commit: 'c2ea5264d62a448aa05c7444413147c2ef35c97f',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 132,
        contentSHA256: '82288f1d0108c3401098edaf42f3bf021fab3a76967e87b4956c0448d2d859aa',
        inventorySHA256: '5dea232f42b6becb2ac235346caab170fbbc651d6765671146711309222403ee',
      },
      {
        label: 'PR62',
        commit: '2a5b7f671ea6dc0ff7ff81140ad693c00e616602',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 132,
        contentSHA256: 'afe31acef383535868ef666df39833bcf21c63894839c6bc74d015f5d5b03b92',
        inventorySHA256: '21a31f3ee3317f09fe28a4740ed334401a8f60b5a90c5e2d96674ee850a468cd',
      },
      {
        label: 'PR63',
        commit: '1126f52745f3616e10f9a24655ccf90e81040af6',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 120,
        contentSHA256: '3362d741278eb26510d86411429936cd0a0168a280e54a5e96c96d249517a9f7',
        inventorySHA256: '5919bb8d187bcd5f21d22d0b070c40b9ca48122da0e4fe3f9221602210c441b9',
      },
      {
        label: 'PR64',
        commit: '916f091c02c56852383eef3c95118668fd5cf695',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 132,
        contentSHA256: '52213df870fc35c8d3665d7099e716bae1804c7b91a93c635d59c4ad4ac2915e',
        inventorySHA256: 'ca48400e61f3d043301555001ecf3755c4a3924eff432e44016b2c13d726aea7',
      },
      {
        label: 'PR65',
        commit: '077ea1c51eac72eb51be0e1156627f9951b285ce',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 132,
        contentSHA256: 'd9f0a853b4b5acfbf8109e190421118cae415b480b4ba46378f1f9b6107cab8c',
        inventorySHA256: '833b29e2f480aba7e8e43c62b30ce38d3baa222446d008987839b44e7a8eff5b',
      },
      {
        label: 'PR66',
        commit: '56b2a2a7ea9187ea306fc0fdc568a3233cbccefc',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 120,
        contentSHA256: '55d9718793fb346847d3eeaa53687dc48e2245d13308057836653efdaa249c73',
        inventorySHA256: 'e987d46e404b3baa8aa065d240d265b65da7dba35047faeb0f1a981f24ba4ab8',
      },
      {
        label: 'PR67',
        commit: '522606af91448a5439a460ef28213ce131a721a4',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR68',
        commit: '9aed0af286e90fc30722f2f3a59223a0d251ae51',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR69',
        commit: 'b7cf76760af225e45495c71f5de0a5dfaa044115',
        jsonFiles: 0,
        invalidJSON: 0,
        ruleConfigFiles: 0,
        ruleCount: 0,
        projections: 0,
        contentSHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        inventorySHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      {
        label: 'PR70',
        commit: 'd7115b3e0e1eac5ad99160e19498590c1b4481a2',
        jsonFiles: 2,
        invalidJSON: 0,
        ruleConfigFiles: 2,
        ruleCount: 60,
        projections: 132,
        contentSHA256: '1d3c17f41840922a27e8e08e7160c1d7da861d8ce2eae5920802d2c85ebdc9b4',
        inventorySHA256: 'b22ff09d5f2b09bdfc0700498473e25e637d63380e04ec77b62308577fec95a1',
      },
      {
        label: 'PR71-working',
        commit: 'working-tree',
        jsonFiles: 13,
        invalidJSON: 0,
        ruleConfigFiles: 13,
        ruleCount: 1418,
        projections: 1457,
        contentSHA256: '7f8425a7714fd40aeeade014ac16f0387b610d32db5f790f73baf9687b4bc084',
        inventorySHA256: '5959366440a8c748811c136609c005d5bde40561802a66496f60ef07eded7802',
      },
    ],
    inventorySHA256: '946af46195bc78f79ddf51e69b676ff134ac4db52f69f4def14eed29c54d78c5',
  },
  keys: String.raw`
["callee","","$().html"]
["callee","","*.$where"]
["callee","","*.aggregate"]
["callee","","*.countDocuments"]
["callee","","*.createContextualFragment"]
["callee","","*.deleteMany"]
["callee","","*.deleteOne"]
["callee","","*.distinct"]
["callee","","*.find"]
["callee","","*.findOne"]
["callee","","*.findOneAndDelete"]
["callee","","*.findOneAndReplace"]
["callee","","*.findOneAndUpdate"]
["callee","","*.insertAdjacentHTML"]
["callee","","*.objects.raw"]
["callee","","*.updateMany"]
["callee","","*.updateOne"]
["callee","","@alipay/egg-slark.default.generate"]
["callee","","@alipay/egg-slark.generate"]
["callee","","Astro.redirect"]
["callee","","Blade.render"]
["callee","","Bun.escapeHTML"]
["callee","","Chromium"]
["callee","","DB.raw"]
["callee","","DB.select"]
["callee","","DOMPurify.sanitize"]
["callee","","Db.execute"]
["callee","","Db.query"]
["callee","","Document.parseHTMLUnsafe"]
["callee","","File"]
["callee","","FileInputStream"]
["callee","","FileOutputStream"]
["callee","","FileReader"]
["callee","","FileWriter"]
["callee","","Flask.send_from_directory"]
["callee","","Function"]
["callee","","Handlebars.SafeString"]
["callee","","Handlebars.escapeExpression"]
["callee","","Handlebars.precompile"]
["callee","","JSON.parse"]
["callee","","JSON.stringify"]
["callee","","Model.where"]
["callee","","Mustache.escape"]
["callee","","Mustache.render"]
["callee","","MyModel.objects.raw"]
["callee","","MyModel.raw"]
["callee","","NextResponse.redirect"]
["callee","","NextResponse.rewrite"]
["callee","","Number"]
["callee","","Pattern.quote"]
["callee","","Prisma.raw"]
["callee","","ProcessBuilder"]
["callee","","RegExp.escape"]
["callee","","Request.cookie"]
["callee","","Request.header"]
["callee","","Request.input"]
["callee","","Request.query"]
["callee","","Runtime.getRuntime().exec"]
["callee","","SimpleXMLElement"]
["callee","","SinkUtil.sink"]
["callee","","Socket"]
["callee","","Symfony\\Component\\Process\\Process"]
["callee","","Symfony\\Component\\Process\\Process::fromShellCommandline"]
["callee","","Template.render"]
["callee","","URL"]
["callee","","User.aggregate"]
["callee","","User.find"]
["callee","","User.query().whereRaw"]
["callee","","View.display"]
["callee","","WebSocket"]
["callee","","YAML.stringify"]
["callee","","[innerHTML]"]
["callee","","_.defaultsDeep"]
["callee","","_.escape"]
["callee","","_.merge"]
["callee","","_.mergeWith"]
["callee","","_.set"]
["callee","","_.template"]
["callee","","__taint_sink"]
["callee","","absint"]
["callee","","addslashes"]
["callee","","agent.streamChat"]
["callee","","agentWhiteList.includes"]
["callee","","aiofiles.open"]
["callee","","aiohttp.ClientSession.get"]
["callee","","aiohttp.request"]
["callee","","apache_request_headers"]
["callee","","app.curl"]
["callee","","args.Peek"]
["callee","","assert"]
["callee","","asyncio.create_subprocess_shell"]
["callee","","axios"]
["callee","","axios.delete"]
["callee","","axios.get"]
["callee","","axios.post"]
["callee","","axios.put"]
["callee","","axios.request"]
["callee","","base64_encode"]
["callee","","basename"]
["callee","","bedrock.invoke_model"]
["callee","","bin2hex"]
["callee","","bleach.clean"]
["callee","","blobServiceClient.getContainerClient"]
["callee","","body"]
["callee","","bottle.HTTPResponse"]
["callee","","bottle.html_escape"]
["callee","","bs4.dammit.EntitySubstitution.substitute_html"]
["callee","","bs4.dammit.EntitySubstitution.substitute_xml"]
["callee","","call"]
["callee","","call_user_func"]
["callee","","call_user_func_array"]
["callee","","chameleon.PageTemplate"]
["callee","","cherrypy.request.headers.get"]
["callee","","chi.URLParam"]
["callee","","chi.URLParamFromCtx"]
["callee","","child_process.exec"]
["callee","","child_process.execFile"]
["callee","","child_process.execFileSync"]
["callee","","child_process.execSync"]
["callee","","child_process.fork"]
["callee","","child_process.spawn"]
["callee","","child_process.spawnSync"]
["callee","","chmod"]
["callee","","chown"]
["callee","","chroot"]
["callee","","clickhouse.query"]
["callee","","cluster.setupPrimary"]
["callee","","collection.aggregate"]
["callee","","collection.find"]
["callee","","conn.Query"]
["callee","","conn.QueryOne"]
["callee","","conn.Queue"]
["callee","","conn.QueueOne"]
["callee","","conn.Write"]
["callee","","conn.WriteOne"]
["callee","","conn.query"]
["callee","","connection.execute"]
["callee","","connection.local"]
["callee","","connection.query"]
["callee","","connection.run"]
["callee","","console.error"]
["callee","","console.log"]
["callee","","console.warn"]
["callee","","context.invocation_metadata"]
["callee","","context.peer"]
["callee","","copy"]
["callee","","create_function"]
["callee","","crypto.createCipher"]
["callee","","crypto.createHash"]
["callee","","ctx.Hostname"]
["callee","","ctx.ParamsInt"]
["callee","","ctx.PostBody"]
["callee","","ctx.QueryBool"]
["callee","","ctx.QueryInt"]
["callee","","ctx.UserValue"]
["callee","","ctx.app.mysql.query"]
["callee","","ctx.curl"]
["callee","","ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]
["callee","","ctx.oneapi.chairmosn.EchoFacade.echo"]
["callee","","ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]
["callee","","ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","ctx.redirect"]
["callee","","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]
["callee","","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]
["callee","","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]
["callee","","ctype_alnum"]
["callee","","ctype_alpha"]
["callee","","ctype_digit"]
["callee","","curl_exec"]
["callee","","curl_init"]
["callee","","curl_setopt"]
["callee","","cursor.execute"]
["callee","","cursor.executemany"]
["callee","","dangerouslySetInnerHTML"]
["callee","","dataSource.query"]
["callee","","db.execute_sql"]
["callee","","db.query"]
["callee","","db2_exec"]
["callee","","dechex"]
["callee","","decode_message"]
["callee","","deepmerge"]
["callee","","dirname"]
["callee","","django.db.models.expressions.RawSQL"]
["callee","","django.http.HttpResponse"]
["callee","","django.http.HttpResponseRedirect"]
["callee","","django.settings.SECRET_KEY"]
["callee","","django.shortcuts.redirect"]
["callee","","django.shortcuts.render"]
["callee","","django.template.defaultfilters.escape_filter"]
["callee","","django.template.defaultfilters.force_escape"]
["callee","","django.utils.html.conditional_escape"]
["callee","","django.utils.html.escape"]
["callee","","django.utils.html.escapejs"]
["callee","","django.utils.html.json_script"]
["callee","","django.utils.safestring.mark_safe"]
["callee","","dns.lookup"]
["callee","","dns.resolve4"]
["callee","","dns_get_record"]
["callee","","doT.template"]
["callee","","document.write"]
["callee","","document.writeln"]
["callee","","dom-iterator.next"]
["callee","","domParser.parseFromString"]
["callee","","dotenv_values"]
["callee","","drizzle.sql.raw"]
["callee","","duckdb.sql"]
["callee","","e"]
["callee","","echo"]
["callee","","ejs.compile"]
["callee","","ejs.render"]
["callee","","elastic.search"]
["callee","","electron.shell.openExternal"]
["callee","","element.insertAdjacentHTML"]
["callee","","element.setHTMLUnsafe"]
["callee","","encodeURIComponent"]
["callee","","engine.execute"]
["callee","","entities.encodeHTML"]
["callee","","entities.encodeNonAsciiHTML"]
["callee","","entities.encodeXML"]
["callee","","entities.escapeText"]
["callee","","entities.escapeUTF8"]
["callee","","environment.compile_expression"]
["callee","","error_log"]
["callee","","esc"]
["callee","","esc_attr"]
["callee","","esc_html"]
["callee","","esc_js"]
["callee","","esc_textarea"]
["callee","","esc_xml"]
["callee","","escapeshellarg"]
["callee","","escapeshellcmd"]
["callee","","eta.renderString"]
["callee","","eval"]
["callee","","event.get_body"]
["callee","","exec"]
["callee","","exec.Command"]
["callee","","exec.CommandContext"]
["callee","","exec.LookPath"]
["callee","","execFile"]
["callee","","execFileSync"]
["callee","","execSync"]
["callee","","execa"]
["callee","","execaCommand"]
["callee","","execaSync"]
["callee","","execute"]
["callee","","exif_read_data"]
["callee","","express.static"]
["callee","","extend"]
["callee","","fastapi.Response"]
["callee","","fastapi.responses.FileResponse"]
["callee","","fastapi.responses.HTMLResponse"]
["callee","","fastapi.responses.RedirectResponse"]
["callee","","fetch"]
["callee","","file"]
["callee","","file_exists"]
["callee","","file_get_contents"]
["callee","","file_put_contents"]
["callee","","filemtime"]
["callee","","fileperms"]
["callee","","filesize"]
["callee","","filetype"]
["callee","","filter_input"]
["callee","","filter_var"]
["callee","","flask.Response"]
["callee","","flask.make_response"]
["callee","","flask.redirect"]
["callee","","flask.render_template"]
["callee","","flask.render_template_string"]
["callee","","flask.send_file"]
["callee","","flask.send_from_directory"]
["callee","","floatval"]
["callee","","fopen"]
["callee","","fputcsv"]
["callee","","frame.query"]
["callee","","fs.createReadStream"]
["callee","","fs.createWriteStream"]
["callee","","fs.open"]
["callee","","fs.opendir"]
["callee","","fs.promises.access"]
["callee","","fs.promises.copyFile"]
["callee","","fs.promises.mkdir"]
["callee","","fs.promises.readFile"]
["callee","","fs.promises.rename"]
["callee","","fs.promises.rm"]
["callee","","fs.promises.unlink"]
["callee","","fs.promises.writeFile"]
["callee","","fs.readFile"]
["callee","","fs.readFileSync"]
["callee","","fs.readdir"]
["callee","","fs.rm"]
["callee","","fs.rmSync"]
["callee","","fs.stat"]
["callee","","fs.unlink"]
["callee","","fs.unlinkSync"]
["callee","","fs.watch"]
["callee","","fs.writeFile"]
["callee","","fs.writeFileSync"]
["callee","","fs/promises.readFile"]
["callee","","fsockopen"]
["callee","","fsspec.open"]
["callee","","fwrite"]
["callee","","get"]
["callee","","get_argument"]
["callee","","get_arguments"]
["callee","","get_headers"]
["callee","","get_json"]
["callee","","getallheaders"]
["callee","","getenv"]
["callee","","getimagesize"]
["callee","","glob"]
["callee","","glob.escape"]
["callee","","glob.glob"]
["callee","","globalThis.RegExp"]
["callee","","globalThis.fetch"]
["callee","","got"]
["callee","","got.get"]
["callee","","got.post"]
["callee","","grpc.Client"]
["callee","","gzopen"]
["callee","","h"]
["callee","","h.response"]
["callee","","h3.send"]
["callee","","handle_request"]
["callee","","handlebars.compile"]
["callee","","he.encode"]
["callee","","he.escape"]
["callee","","header"]
["callee","","header.PeekCookie"]
["callee","","header_remove"]
["callee","","highlight_file"]
["callee","","hono.Context.html"]
["callee","","hono.Context.redirect"]
["callee","","html.escape"]
["callee","","htmlEntities.encode"]
["callee","","htmlEscaper.escape"]
["callee","","htmlentities"]
["callee","","htmlspecialchars"]
["callee","","http.Get"]
["callee","","http.Head"]
["callee","","http.NewRequest"]
["callee","","http.NewRequestWithContext"]
["callee","","http.Post"]
["callee","","http.PostForm"]
["callee","","http.client.HTTPConnection.request"]
["callee","","http.get"]
["callee","","http.request"]
["callee","","http2.connect"]
["callee","","http2stream.end"]
["callee","","http_response_code"]
["callee","","https.Agent"]
["callee","","https.get"]
["callee","","https.request"]
["callee","","httpx.AsyncClient.get"]
["callee","","httpx.delete"]
["callee","","httpx.get"]
["callee","","httpx.patch"]
["callee","","httpx.post"]
["callee","","httpx.put"]
["callee","","httpx.request"]
["callee","","igbinary_unserialize"]
["callee","","importlib.import_module"]
["callee","","importlib.machinery.SourceFileLoader"]
["callee","","importlib.util.spec_from_file_location"]
["callee","","include"]
["callee","","include_once"]
["callee","","input"]
["callee","","insecure_channel"]
["callee","","inspector.open"]
["callee","","intval"]
["callee","","invocation_metadata"]
["callee","","io.open"]
["callee","","io.to"]
["callee","","ioredis.call"]
["callee","","ioredis.defineCommand"]
["callee","","ioutil.ReadFile"]
["callee","","ioutil.WriteFile"]
["callee","","is_dir"]
["callee","","is_file"]
["callee","","is_numeric"]
["callee","","is_readable"]
["callee","","jQuery().html"]
["callee","","jQuery.html"]
["callee","","java.io.File"]
["callee","","java.io.FileInputStream"]
["callee","","java.net.URL"]
["callee","","jinja2.Environment.from_string"]
["callee","","jinja2.Template"]
["callee","","jinja2.filters.do_forceescape"]
["callee","","jose.decodeJwt"]
["callee","","jose.jwtVerify"]
["callee","","js-yaml.load"]
["callee","","js2py.eval_js"]
["callee","","json"]
["callee","","json.xxdumps"]
["callee","","json_encode"]
["callee","","jsonwebtoken.decode"]
["callee","","jsonwebtoken.verify"]
["callee","","knex.havingRaw"]
["callee","","knex.orderByRaw"]
["callee","","knex.raw"]
["callee","","knex.schema.raw"]
["callee","","knex.whereRaw"]
["callee","","langchain_core.prompts.PromptTemplate.from_template"]
["callee","","ldap.search"]
["callee","","ldap.search_ext_s"]
["callee","","ldap.search_s"]
["callee","","ldap3.Connection.search"]
["callee","","ldap3.utils.conv.escape_filter_chars"]
["callee","","ldap3.utils.dn.escape_rdn"]
["callee","","ldap_add"]
["callee","","ldap_connection.modify_dn"]
["callee","","ldap_connection.search"]
["callee","","ldap_escape"]
["callee","","ldap_list"]
["callee","","ldap_modify"]
["callee","","ldap_read"]
["callee","","ldap_search"]
["callee","","libxml_disable_entity_loader"]
["callee","","liquid.parseAndRender"]
["callee","","load"]
["callee","","loads"]
["callee","","lodash.defaultsDeep"]
["callee","","lodash.escape"]
["callee","","lodash.merge"]
["callee","","lodash.mergeWith"]
["callee","","lodash.set"]
["callee","","lodash.template"]
["callee","","lodash.toSafeInteger"]
["callee","","logging.Logger.error"]
["callee","","logging.Logger.info"]
["callee","","logging.exception"]
["callee","","lookup.get_template"]
["callee","","lstat"]
["callee","","lxml.etree.XML"]
["callee","","lxml.etree.XPath"]
["callee","","lxml.etree.XSLT"]
["callee","","lxml.etree._Element.xpath"]
["callee","","lxml.etree.fromstring"]
["callee","","lxml.etree.parse"]
["callee","","mail"]
["callee","","mako.filters.html_entities_escape"]
["callee","","mako.filters.html_escape"]
["callee","","mako.filters.xml_escape"]
["callee","","mako.template.Template"]
["callee","","markupsafe.Markup.escape"]
["callee","","markupsafe.escape"]
["callee","","markupsafe.escape_silent"]
["callee","","marshal.loads"]
["callee","","md5_file"]
["callee","","metadata.ValueFromIncomingContext"]
["callee","","mikroConnection.execute"]
["callee","","mistune.escape"]
["callee","","mistune.safe_entity"]
["callee","","mkdir"]
["callee","","mongoose.sanitizeFilter"]
["callee","","motor_collection.find_one"]
["callee","","move_uploaded_file"]
["callee","","msgpack.encode"]
["callee","","mssql.Request.batch"]
["callee","","mysql2.createConnection.query"]
["callee","","mysql_cursor.executemany"]
["callee","","mysql_query"]
["callee","","mysqli_execute_query"]
["callee","","mysqli_multi_query"]
["callee","","mysqli_prepare"]
["callee","","mysqli_query"]
["callee","","mysqli_real_escape_string"]
["callee","","mysqli_real_query"]
["callee","","navigateTo"]
["callee","","net.connect"]
["callee","","net.createConnection"]
["callee","","next/headers.cookies"]
["callee","","next/headers.headers"]
["callee","","next/navigation.redirect"]
["callee","","next/server.NextResponse.redirect"]
["callee","","nh3.clean"]
["callee","","nh3.clean_text"]
["callee","","node-fetch"]
["callee","","node-serialize.unserialize"]
["callee","","node:vm.runInContext"]
["callee","","node:vm.runInNewContext"]
["callee","","node:vm.runInThisContext"]
["callee","","node:vm2.VM.run"]
["callee","","nunjucks.compile"]
["callee","","nunjucks.lib.escape"]
["callee","","nunjucks.renderString"]
["callee","","odbc_exec"]
["callee","","on_event"]
["callee","","on_message"]
["callee","","open"]
["callee","","opendir"]
["callee","","os.Create"]
["callee","","os.Environ"]
["callee","","os.LookupEnv"]
["callee","","os.Open"]
["callee","","os.OpenFile"]
["callee","","os.ReadFile"]
["callee","","os.Remove"]
["callee","","os.RemoveAll"]
["callee","","os.WriteFile"]
["callee","","os.execl"]
["callee","","os.execle"]
["callee","","os.execlp"]
["callee","","os.execlpe"]
["callee","","os.execv"]
["callee","","os.execve"]
["callee","","os.execvp"]
["callee","","os.execvpe"]
["callee","","os.getenv"]
["callee","","os.popen"]
["callee","","os.posix_spawn"]
["callee","","os.posix_spawnp"]
["callee","","os.remove"]
["callee","","os.rename"]
["callee","","os.rmdir"]
["callee","","os.spawnv"]
["callee","","os.spawnvp"]
["callee","","os.system"]
["callee","","os.unlink"]
["callee","","page.evaluate"]
["callee","","page.goto"]
["callee","","page.setContent"]
["callee","","pandas.read_json"]
["callee","","pandas.read_sql_query"]
["callee","","parseInt"]
["callee","","parse_args"]
["callee","","parse_ini_file"]
["callee","","parse_qs"]
["callee","","passthru"]
["callee","","path.basename"]
["callee","","path.posix.basename"]
["callee","","path.win32.basename"]
["callee","","pathlib.Path.open"]
["callee","","pathlib.Path.read_bytes"]
["callee","","pathlib.Path.read_text"]
["callee","","pathlib.Path.write_bytes"]
["callee","","pathlib.Path.write_text"]
["callee","","pcntl_exec"]
["callee","","peer.FromContext"]
["callee","","pfsockopen"]
["callee","","pg.fetch"]
["callee","","pg.fetchrow"]
["callee","","pgFormat.ident"]
["callee","","pgFormat.literal"]
["callee","","pg_escape_identifier"]
["callee","","pg_escape_literal"]
["callee","","pg_escape_string"]
["callee","","pg_prepare"]
["callee","","pg_query"]
["callee","","pg_query_params"]
["callee","","pg_send_query"]
["callee","","pg_send_query_params"]
["callee","","pickle.dump"]
["callee","","pickle.dumps"]
["callee","","pickle.load"]
["callee","","pickle.loads"]
["callee","","pino.info"]
["callee","","polars.read_database"]
["callee","","pool.query"]
["callee","","popen"]
["callee","","postgresClient.unsafe"]
["callee","","preg_replace"]
["callee","","print"]
["callee","","print_r"]
["callee","","printf"]
["callee","","prisma.$executeRawUnsafe"]
["callee","","prisma.$queryRawUnsafe"]
["callee","","proc_open"]
["callee","","proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","psycopg.sql.SQL"]
["callee","","pug.compile"]
["callee","","pug.render"]
["callee","","pug.renderFile"]
["callee","","pyramid.response.Response"]
["callee","","querystring.escape"]
["callee","","querystring.stringify"]
["callee","","range.createContextualFragment"]
["callee","","raw"]
["callee","","rawurlencode"]
["callee","","re.compile"]
["callee","","re.escape"]
["callee","","read"]
["callee","","read_string"]
["callee","","readfile"]
["callee","","readgzfile"]
["callee","","readline"]
["callee","","readlink"]
["callee","","realpath"]
["callee","","receive_json"]
["callee","","receive_text"]
["callee","","redirect"]
["callee","","redis.eval"]
["callee","","redis.sendCommand"]
["callee","","regex.compile"]
["callee","","regex.escape"]
["callee","","regex.fullmatch"]
["callee","","remix.redirect"]
["callee","","rename"]
["callee","","reply.redirect"]
["callee","","reply.send"]
["callee","","repository.query"]
["callee","","request"]
["callee","","request.COOKIES.get"]
["callee","","request.GET.get"]
["callee","","request.META.get"]
["callee","","request.POST.get"]
["callee","","request.args.get"]
["callee","","request.cookies.get"]
["callee","","request.decodedPath"]
["callee","","request.form.get"]
["callee","","request.getAttribute"]
["callee","","request.getClientIp"]
["callee","","request.getContent"]
["callee","","request.getCookieParams"]
["callee","","request.getHeaderLine"]
["callee","","request.getJSON"]
["callee","","request.getJsonVar"]
["callee","","request.getParsedBody"]
["callee","","request.getPayload"]
["callee","","request.getQueryParam"]
["callee","","request.getQueryParams"]
["callee","","request.getRawBody"]
["callee","","request.getRawInput"]
["callee","","request.getRequestTarget"]
["callee","","request.getServerParam"]
["callee","","request.getServerParams"]
["callee","","request.getUploadedFiles"]
["callee","","request.getUri"]
["callee","","request.get_body_argument"]
["callee","","request.get_body_arguments"]
["callee","","request.get_cookie"]
["callee","","request.get_data"]
["callee","","request.get_header"]
["callee","","request.get_media"]
["callee","","request.get_param"]
["callee","","request.get_param_as_json"]
["callee","","request.get_query_argument"]
["callee","","request.get_secure_cookie"]
["callee","","request.get_signed_cookie"]
["callee","","request.headers.get"]
["callee","","request.match_info.get"]
["callee","","request.matchdict.get"]
["callee","","request.params.get"]
["callee","","request.path_params.get"]
["callee","","request.query_params.get"]
["callee","","request.query_params.getlist"]
["callee","","request.toArray"]
["callee","","request.urlopen"]
["callee","","requests.get"]
["callee","","requests.head"]
["callee","","requests.post"]
["callee","","requests.request"]
["callee","","require"]
["callee","","require_once"]
["callee","","res.download"]
["callee","","res.end"]
["callee","","res.header"]
["callee","","res.json"]
["callee","","res.location"]
["callee","","res.redirect"]
["callee","","res.send"]
["callee","","res.sendFile"]
["callee","","res.setHeader"]
["callee","","res.status().send"]
["callee","","res.write"]
["callee","","response.end"]
["callee","","response.send"]
["callee","","response.write"]
["callee","","rimraf"]
["callee","","rmdir"]
["callee","","rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","s3.GetObjectCommand"]
["callee","","s3.PutObjectCommand"]
["callee","","s3.download_file"]
["callee","","s3.upload_file"]
["callee","","sanic.response.html"]
["callee","","sanitizeHtml"]
["callee","","scandir"]
["callee","","searchParams.get"]
["callee","","secret.compare"]
["callee","","sequelize.escape"]
["callee","","sequelize.literal"]
["callee","","sequelize.query"]
["callee","","session.execute"]
["callee","","set"]
["callee","","setcookie"]
["callee","","setrawcookie"]
["callee","","sha1_file"]
["callee","","shadowRoot.setHTMLUnsafe"]
["callee","","shell_exec"]
["callee","","shelljs.exec"]
["callee","","shelve.open"]
["callee","","shlex.quote"]
["callee","","shutil.chown"]
["callee","","shutil.copy"]
["callee","","shutil.copy2"]
["callee","","shutil.copyfile"]
["callee","","shutil.copytree"]
["callee","","shutil.move"]
["callee","","shutil.rmtree"]
["callee","","shutil.unpack_archive"]
["callee","","simplexml_load_file"]
["callee","","simplexml_load_string"]
["callee","","smart_open.open"]
["callee","","smtplib.SMTP.sendmail"]
["callee","","socket_bind"]
["callee","","socket_connect"]
["callee","","spawn"]
["callee","","spawnSync"]
["callee","","sqlalchemy.literal_column"]
["callee","","sqlalchemy.text"]
["callee","","sqlite3.connect"]
["callee","","sqlstring.escape"]
["callee","","sqlstring.escapeId"]
["callee","","squirrel.Delete"]
["callee","","squirrel.Expr"]
["callee","","squirrel.Insert"]
["callee","","squirrel.Select"]
["callee","","squirrel.Update"]
["callee","","ssh.exec_command"]
["callee","","ssh2-sftp-client.get"]
["callee","","ssh2-sftp-client.put"]
["callee","","ssh2_exec"]
["callee","","starlette.responses.FileResponse"]
["callee","","starlette.responses.HTMLResponse"]
["callee","","starlette.responses.RedirectResponse"]
["callee","","stat"]
["callee","","storage.bucket"]
["callee","","str_replace"]
["callee","","stream_socket_client"]
["callee","","stream_socket_server"]
["callee","","strip_tags"]
["callee","","strlen"]
["callee","","structlog.get_logger().msg"]
["callee","","subprocess.Popen"]
["callee","","subprocess.call"]
["callee","","subprocess.check_call"]
["callee","","subprocess.check_output"]
["callee","","subprocess.getoutput"]
["callee","","subprocess.getstatusoutput"]
["callee","","subprocess.run"]
["callee","","superagent.get"]
["callee","","superagent.post"]
["callee","","symlink"]
["callee","","sys.stdin.read"]
["callee","","syscall.Exec"]
["callee","","syscall.ForkExec"]
["callee","","syslog"]
["callee","","system"]
["callee","","tar.extract"]
["callee","","tarfile.TarFile.extract"]
["callee","","tarfile.TarFile.extractall"]
["callee","","tarfile.open"]
["callee","","tempfile.mktemp"]
["callee","","tempnam"]
["callee","","this.app.curl"]
["callee","","this.app.mysql.query"]
["callee","","this.ctx.app.mysql.query"]
["callee","","this.ctx.curl"]
["callee","","this.ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]
["callee","","this.ctx.oneapi.chairmosn.EchoFacade.echo"]
["callee","","this.ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]
["callee","","this.ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","this.ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","this.ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]
["callee","","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]
["callee","","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]
["callee","","this.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]
["callee","","this.oneapi.chairmosn.EchoFacade.echo"]
["callee","","this.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]
["callee","","this.proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","this.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","this.proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","this.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["callee","","this.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["callee","","this.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["callee","","tls.connect"]
["callee","","tmpfile"]
["callee","","tornado.escape.xhtml_escape"]
["callee","","tornado.template.Template"]
["callee","","touch"]
["callee","","traceback.print_exc"]
["callee","","undici.fetch"]
["callee","","undici.request"]
["callee","","unlink"]
["callee","","unserialize"]
["callee","","uri.LastPathSegment"]
["callee","","urlencode"]
["callee","","urllib.request.urlopen"]
["callee","","urllib.request.urlretrieve"]
["callee","","urllib3.request"]
["callee","","urlopen"]
["callee","","util.stripVTControlCharacters"]
["callee","","v-html"]
["callee","","validateTaint"]
["callee","","validator.escape"]
["callee","","validator.stripLow"]
["callee","","vm.Script"]
["callee","","vm.compileFunction"]
["callee","","vm.runInContext"]
["callee","","vm.runInNewContext"]
["callee","","vm.runInThisContext"]
["callee","","vm2.VM.run"]
["callee","","vprintf"]
["callee","","webContents.executeJavaScript"]
["callee","","webContents.loadURL"]
["callee","","webob.Response"]
["callee","","winston.info"]
["callee","","worker_threads.Worker"]
["callee","","wp_add_inline_script"]
["callee","","wp_die"]
["callee","","wp_get_raw_referer"]
["callee","","wp_kses_data"]
["callee","","wp_kses_post"]
["callee","","wp_redirect"]
["callee","","wp_remote_get"]
["callee","","wp_remote_post"]
["callee","","wp_remote_request"]
["callee","","wp_safe_remote_get"]
["callee","","xml.dom.minidom.parseString"]
["callee","","xml.etree.ElementTree.Element.find"]
["callee","","xml.etree.ElementTree.Element.findall"]
["callee","","xml.etree.ElementTree.parse"]
["callee","","xml.sax.saxutils.escape"]
["callee","","xml.sax.saxutils.quoteattr"]
["callee","","xml_parse"]
["callee","","xml_parse_into_struct"]
["callee","","xss"]
["callee","","xss.escapeAttrValue"]
["callee","","xss.escapeHtml"]
["callee","","yaml.dump"]
["callee","","yaml.load"]
["callee","","yaml.unsafe_load"]
["callee","","yaml.unsafe_load_all"]
["callee","","yaml_parse"]
["callee","","yaml_parse_file"]
["callee","","zip_archive.extract"]
["callee","","zipfile.ZipFile.extract"]
["callee","","zipfile.ZipFile.extractall"]
["callee","*","exec"]
["callee","*","fieldRaw"]
["callee","*","getAllGetAndPost"]
["callee","*","getAllRequest"]
["callee","*","getCookie"]
["callee","*","getEnv"]
["callee","*","getHeader"]
["callee","*","getPost"]
["callee","*","getQuery"]
["callee","*","getRequest"]
["callee","*","getUnSafeData"]
["callee","*","having"]
["callee","*","input"]
["callee","*","multi_query"]
["callee","*","orderRaw"]
["callee","*","param"]
["callee","*","prepare"]
["callee","*","query"]
["callee","*","queryColumn"]
["callee","*","queryValue"]
["callee","*","whereExp"]
["callee","*","whereRaw"]
["callee","*Collection","Aggregate"]
["callee","*Collection","CountDocuments"]
["callee","*Collection","DeleteMany"]
["callee","*Collection","DeleteOne"]
["callee","*Collection","Distinct"]
["callee","*Collection","Find"]
["callee","*Collection","FindOne"]
["callee","*Collection","FindOneAndDelete"]
["callee","*Collection","FindOneAndReplace"]
["callee","*Collection","FindOneAndUpdate"]
["callee","*Collection","ReplaceOne"]
["callee","*Collection","UpdateMany"]
["callee","*Collection","UpdateOne"]
["callee","*Collection","Watch"]
["callee","*DB","Exec"]
["callee","*DB","ExecContext"]
["callee","*DB","Get"]
["callee","*DB","MustExec"]
["callee","*DB","NamedExec"]
["callee","*DB","NamedQuery"]
["callee","*DB","Query"]
["callee","*DB","QueryContext"]
["callee","*DB","QueryRow"]
["callee","*DB","QueryRowContext"]
["callee","*DB","Queryx"]
["callee","*DB","Select"]
["callee","*Engine","Alias"]
["callee","*Engine","And"]
["callee","*Engine","Exec"]
["callee","*Engine","GroupBy"]
["callee","*Engine","Having"]
["callee","*Engine","In"]
["callee","*Engine","Join"]
["callee","*Engine","NamedQuery"]
["callee","*Engine","NotIn"]
["callee","*Engine","Or"]
["callee","*Engine","OrderBy"]
["callee","*Engine","Query"]
["callee","*Engine","QueryInterface"]
["callee","*Engine","QueryString"]
["callee","*Engine","SQL"]
["callee","*Engine","Select"]
["callee","*Engine","SetExpr"]
["callee","*Engine","Sum"]
["callee","*Engine","SumInt"]
["callee","*Engine","Sums"]
["callee","*Engine","SumsInt"]
["callee","*Engine","Where"]
["callee","*Session","Alias"]
["callee","*Session","And"]
["callee","*Session","Exec"]
["callee","*Session","GroupBy"]
["callee","*Session","Having"]
["callee","*Session","In"]
["callee","*Session","Join"]
["callee","*Session","NamedQuery"]
["callee","*Session","NotIn"]
["callee","*Session","Or"]
["callee","*Session","OrderBy"]
["callee","*Session","Query"]
["callee","*Session","QueryInterface"]
["callee","*Session","QueryString"]
["callee","*Session","SQL"]
["callee","*Session","Select"]
["callee","*Session","SetExpr"]
["callee","*Session","Sum"]
["callee","*Session","SumInt"]
["callee","*Session","Sums"]
["callee","*Session","SumsInt"]
["callee","*Session","Where"]
["callee","*Tx","Exec"]
["callee","*Tx","Query"]
["callee","*Tx","QueryRow"]
["callee","*bluemonday.Policy","Sanitize"]
["callee","*database/sql.DB","Exec"]
["callee","*database/sql.DB","Query"]
["callee","*fasthttp.RequestCtx","PostArgs"]
["callee","*fasthttp.RequestCtx","RequestBodyStream"]
["callee","*fasthttp.RequestCtx","RequestURI"]
["callee","*fiber.Ctx","GetReqHeaders"]
["callee","*fiber.Ctx","Queries"]
["callee","*fiber.Ctx","SendFile"]
["callee","*flag.FlagSet","GetString"]
["callee","*gin.Context","Bind"]
["callee","*gin.Context","BindHeader"]
["callee","*gin.Context","BindJSON"]
["callee","*gin.Context","BindQuery"]
["callee","*gin.Context","BindUri"]
["callee","*gin.Context","BindWith"]
["callee","*gin.Context","BindXML"]
["callee","*gin.Context","BindYAML"]
["callee","*gin.Context","ClientIP"]
["callee","*gin.Context","ContentType"]
["callee","*gin.Context","Cookie"]
["callee","*gin.Context","DefaultPostForm"]
["callee","*gin.Context","DefaultQuery"]
["callee","*gin.Context","FormFile"]
["callee","*gin.Context","FullPath"]
["callee","*gin.Context","GetHeader"]
["callee","*gin.Context","GetPostForm"]
["callee","*gin.Context","GetPostFormArray"]
["callee","*gin.Context","GetPostFormMap"]
["callee","*gin.Context","GetQuery"]
["callee","*gin.Context","GetQueryArray"]
["callee","*gin.Context","GetQueryMap"]
["callee","*gin.Context","GetRawData"]
["callee","*gin.Context","GetString"]
["callee","*gin.Context","GetStringMap"]
["callee","*gin.Context","GetStringMapString"]
["callee","*gin.Context","GetStringMapStringSlice"]
["callee","*gin.Context","GetStringSlice"]
["callee","*gin.Context","MustBindWith"]
["callee","*gin.Context","Param"]
["callee","*gin.Context","PostForm"]
["callee","*gin.Context","PostFormArray"]
["callee","*gin.Context","PostFormMap"]
["callee","*gin.Context","Query"]
["callee","*gin.Context","QueryArray"]
["callee","*gin.Context","QueryMap"]
["callee","*gin.Context","SaveUploadedFile"]
["callee","*gin.Context","ShouldBind"]
["callee","*gin.Context","ShouldBindBodyWith"]
["callee","*gin.Context","ShouldBindHeader"]
["callee","*gin.Context","ShouldBindJSON"]
["callee","*gin.Context","ShouldBindQuery"]
["callee","*gin.Context","ShouldBindUri"]
["callee","*gin.Context","ShouldBindWith"]
["callee","*gin.Context","ShouldBindXML"]
["callee","*gin.Context","ShouldBindYAML"]
["callee","*gin.Engine","LoadHTMLFiles"]
["callee","*gin.Engine","LoadHTMLGlob"]
["callee","*goja.Runtime","RunScript"]
["callee","*goja.Runtime","RunString"]
["callee","*gorm.DB","Create"]
["callee","*gorm.DB","Distinct"]
["callee","*gorm.DB","Exec"]
["callee","*gorm.DB","Find"]
["callee","*gorm.DB","FindInBatches"]
["callee","*gorm.DB","First"]
["callee","*gorm.DB","Group"]
["callee","*gorm.DB","Having"]
["callee","*gorm.DB","Joins"]
["callee","*gorm.DB","Last"]
["callee","*gorm.DB","Not"]
["callee","*gorm.DB","Or"]
["callee","*gorm.DB","Order"]
["callee","*gorm.DB","Pluck"]
["callee","*gorm.DB","Raw"]
["callee","*gorm.DB","Save"]
["callee","*gorm.DB","Scan"]
["callee","*gorm.DB","Select"]
["callee","*gorm.DB","Statement.AddClause"]
["callee","*gorm.DB","Statement.AddClauseIfNotExists"]
["callee","*gorm.DB","Table"]
["callee","*gorm.DB","Take"]
["callee","*gorm.DB","Update"]
["callee","*gorm.DB","UpdateColumn"]
["callee","*gorm.DB","Updates"]
["callee","*gorm.DB","Where"]
["callee","*http.Client","Do"]
["callee","*http.Client","Get"]
["callee","*http.Client","Post"]
["callee","*http.Request","BasicAuth"]
["callee","*http.Request","Cookies"]
["callee","*http.Request","CookiesNamed"]
["callee","*http.Request","FormValue"]
["callee","*http.Request","GetBody"]
["callee","*http.Request","MultipartReader"]
["callee","*http.Request","ParseMultipartForm"]
["callee","*http.Request","PathValue"]
["callee","*http.Request","PostFormValue"]
["callee","*http.Request","Query"]
["callee","*http.Request","Referer"]
["callee","*http.Request","UserAgent"]
["callee","*kafka.Reader","ReadMessage"]
["callee","*ldap.Conn","SearchWithPaging"]
["callee","*mongo.Collection","Find"]
["callee","*mongo.Collection","FindOne"]
["callee","*net.Dialer","DialContext"]
["callee","*pflag.FlagSet","GetString"]
["callee","*pg.Conn","Exec"]
["callee","*pg.Conn","ExecContext"]
["callee","*pg.Conn","ExecOne"]
["callee","*pg.Conn","ExecOneContext"]
["callee","*pg.Conn","FormatQuery"]
["callee","*pg.Conn","Prepare"]
["callee","*pg.Conn","Query"]
["callee","*pg.Conn","QueryContext"]
["callee","*pg.Conn","QueryOne"]
["callee","*pg.Conn","QueryOneContext"]
["callee","*pg.DB","Exec"]
["callee","*pg.DB","ExecContext"]
["callee","*pg.DB","ExecOne"]
["callee","*pg.DB","ExecOneContext"]
["callee","*pg.DB","FormatQuery"]
["callee","*pg.DB","Prepare"]
["callee","*pg.DB","Query"]
["callee","*pg.DB","QueryContext"]
["callee","*pg.DB","QueryOne"]
["callee","*pg.DB","QueryOneContext"]
["callee","*pg.Query","ColumnExpr"]
["callee","*pg.Query","For"]
["callee","*pg.Query","FormatQuery"]
["callee","*pg.Query","GroupExpr"]
["callee","*pg.Query","Having"]
["callee","*pg.Query","Join"]
["callee","*pg.Query","OrderExpr"]
["callee","*pg.Query","TableExpr"]
["callee","*pg.Query","Where"]
["callee","*pg.Query","WhereIn"]
["callee","*pg.Query","WhereInMulti"]
["callee","*pg.Query","WhereOr"]
["callee","*pg.Tx","FormatQuery"]
["callee","*pg.Tx","Prepare"]
["callee","*redis.Client","Get"]
["callee","*redis.Client","Set"]
["callee","*redis.Client","XAdd"]
["callee","*redis.Client","XRead"]
["callee","*sql.DB","Begin.Exec"]
["callee","*sql.DB","Begin.ExecContext"]
["callee","*sql.DB","Begin.Query"]
["callee","*sql.DB","BeginTx.Exec"]
["callee","*sql.DB","BeginTx.ExecContext"]
["callee","*sql.DB","BeginTx.Query"]
["callee","*sql.DB","ColumnExpr"]
["callee","*sql.DB","DistinctOn"]
["callee","*sql.DB","Exec"]
["callee","*sql.DB","ExecContext"]
["callee","*sql.DB","For"]
["callee","*sql.DB","GroupExpr"]
["callee","*sql.DB","Having"]
["callee","*sql.DB","ModelTableExpr"]
["callee","*sql.DB","NewRaw"]
["callee","*sql.DB","OrderExpr"]
["callee","*sql.DB","Prepare"]
["callee","*sql.DB","PrepareContext"]
["callee","*sql.DB","Query"]
["callee","*sql.DB","QueryContext"]
["callee","*sql.DB","QueryRow"]
["callee","*sql.DB","QueryRowContext"]
["callee","*sql.DB","Raw"]
["callee","*sql.DB","TableExpr"]
["callee","*sql.DB","Where"]
["callee","*sql.DB","WhereOr"]
["callee","*sql.Tx","Exec"]
["callee","*sql.Tx","Query"]
["callee","*sql.Tx","QueryRow"]
["callee","*sqlx.DB","Exec"]
["callee","*sqlx.DB","Get"]
["callee","*sqlx.DB","GetContext"]
["callee","*sqlx.DB","MustExecContext"]
["callee","*sqlx.DB","NamedExecContext"]
["callee","*sqlx.DB","NamedQueryContext"]
["callee","*sqlx.DB","QueryRowx"]
["callee","*sqlx.DB","QueryRowxContext"]
["callee","*sqlx.DB","QueryxContext"]
["callee","*sqlx.DB","Select"]
["callee","*sqlx.DB","SelectContext"]
["callee","*ssh.Session","CombinedOutput"]
["callee","*ssh.Session","Output"]
["callee","*ssh.Session","Run"]
["callee","*tar.Reader","Next"]
["callee","*tar.Writer","WriteHeader"]
["callee","*template.Template","Parse"]
["callee","*texttmpl.Template","ExecuteTemplate"]
["callee","*url.URL","EscapedPath"]
["callee","*url.URL","Query"]
["callee","*xorm.Session","Sql"]
["callee","*zip.File","Open"]
["callee","*zip.Writer","CreateHeader"]
["callee","AlipaySqlEscapeUtil","escapeSql"]
["callee","Class","forName"]
["callee","Client","target"]
["callee","CloseableHttpClient","execute"]
["callee","Connection","prepareStatement"]
["callee","Context","lookup"]
["callee","DB","select"]
["callee","DB","statement"]
["callee","DOMDocument","load"]
["callee","DOMDocument","loadXML"]
["callee","Db","execute"]
["callee","Db","query"]
["callee","DbExecuter","execute"]
["callee","DirContext","lookup"]
["callee","Doctrine\\DBAL\\Connection","executeStatement"]
["callee","DocumentBuilder","parse"]
["callee","EntityManager","createNativeQuery"]
["callee","EntityManager","createQuery"]
["callee","FilenameUtils","getName"]
["callee","Files","newInputStream"]
["callee","Files","readAllBytes"]
["callee","Files","readString"]
["callee","Files","write"]
["callee","GroovyClassLoader","parseClass"]
["callee","GroovySandboxExpressionChecker","getSecureASTCustomizer"]
["callee","GuzzleHttp\\Client","get"]
["callee","GuzzleHttp\\Client","post"]
["callee","GuzzleHttp\\Client","request"]
["callee","GuzzleHttp\\Client","requestAsync"]
["callee","Hessian2Input","readObject"]
["callee","HessianInput","readObject"]
["callee","HttpClient","send"]
["callee","HttpHeaders","getCookies"]
["callee","HttpHeaders","getHeaderString"]
["callee","HttpHeaders","getRequestHeader"]
["callee","HttpHeaders","getRequestHeaders"]
["callee","HttpServletRequest","getHeader"]
["callee","HttpServletRequest","getInputStream"]
["callee","HttpServletRequest","getParameter"]
["callee","HttpServletRequest","getQueryString"]
["callee","HttpServletRequest","getReader"]
["callee","HttpServletResponse","sendRedirect"]
["callee","Illuminate\\Database\\Query\\Builder","whereRaw"]
["callee","Illuminate\\Routing\\Redirector","to"]
["callee","Illuminate\\Support\\Facades\\Blade","render"]
["callee","Illuminate\\Support\\Facades\\Http","get"]
["callee","Illuminate\\Support\\Facades\\Http","post"]
["callee","Illuminate\\Support\\Facades\\Http","send"]
["callee","InitialContext","lookup"]
["callee","Integer","parseInt"]
["callee","JSON","parse"]
["callee","JSON","parseObject"]
["callee","JdbcTemplate","execute"]
["callee","JdbcTemplate","query"]
["callee","Kryo","readClassAndObject"]
["callee","Kryo","readObject"]
["callee","Kryo","readObjectOrNull"]
["callee","Laminas\\Escaper\\Escaper","escapeHtml"]
["callee","Long","parseLong"]
["callee","ObjectInputStream","readObject"]
["callee","ObjectInputStream","readUnshared"]
["callee","PDO","exec"]
["callee","PDO","prepare"]
["callee","PDO","query"]
["callee","PDO","quote"]
["callee","Paths","get"]
["callee","PharData","extractTo"]
["callee","ProcessBuilder","command"]
["callee","Response","seeOther"]
["callee","Response","temporaryRedirect"]
["callee","ResponseBuilder","location"]
["callee","Runtime","exec"]
["callee","Runtime.getRuntime()","exec"]
["callee","SAXBuilder","build"]
["callee","SAXParser","parse"]
["callee","SAXReader","read"]
["callee","ServletRequest","getHeader"]
["callee","ServletRequest","getInputStream"]
["callee","ServletRequest","getParameter"]
["callee","ServletRequest","getReader"]
["callee","SimpleXMLElement","SimpleXMLElement"]
["callee","SimpleXMLElement","load"]
["callee","SimpleXMLElement","loadXML"]
["callee","SimpleXMLIterator","load"]
["callee","Smarty","display"]
["callee","Smarty","fetch"]
["callee","SplFileObject","__construct"]
["callee","Statement","execute"]
["callee","Statement","executeQuery"]
["callee","Statement","executeUpdate"]
["callee","Symfony\\Component\\HttpClient\\HttpClient","request"]
["callee","Symfony\\Component\\HttpFoundation\\RedirectResponse","__construct"]
["callee","Symfony\\Component\\HttpFoundation\\Response","setContent"]
["callee","Twig\\Environment","createTemplate"]
["callee","Twig\\Loader\\ArrayLoader","__construct"]
["callee","URL","openConnection"]
["callee","URL","openStream"]
["callee","UUID","fromString"]
["callee","Unmarshaller","unmarshal"]
["callee","UriInfo","getPath"]
["callee","UriInfo","getPathParameters"]
["callee","UriInfo","getQueryParameters"]
["callee","UriInfo","getRequestUri"]
["callee","XMLDecoder","readObject"]
["callee","XMLReader","XML"]
["callee","XMLReader","open"]
["callee","XMLReader","parse"]
["callee","XStream","fromXML"]
["callee","Yaml","load"]
["callee","Yaml","loadAll"]
["callee","Yaml","loadAs"]
["callee","ZipArchive","extractTo"]
["callee","\\CodeIgniter\\Database\\BaseConnection","simpleQuery"]
["callee","\\DOMDocument","loadHTML"]
["callee","\\DOMDocument","loadHTMLFile"]
["callee","\\Doctrine\\DBAL\\Connection","fetchAllAssociative"]
["callee","\\Doctrine\\DBAL\\Connection","fetchFirstColumn"]
["callee","\\Doctrine\\DBAL\\Connection","fetchOne"]
["callee","\\Doctrine\\DBAL\\Connection","quoteIdentifier"]
["callee","\\Doctrine\\ORM\\EntityManager","createQuery"]
["callee","\\Drupal\\Core\\Render\\Markup","create"]
["callee","\\Illuminate\\Database\\Query\\Builder","fromRaw"]
["callee","\\Illuminate\\Database\\Query\\Builder","groupByRaw"]
["callee","\\Illuminate\\Database\\Query\\Builder","havingRaw"]
["callee","\\Illuminate\\Database\\Query\\Builder","orderByRaw"]
["callee","\\Illuminate\\Database\\Query\\Builder","selectRaw"]
["callee","\\Illuminate\\View\\Compilers\\BladeCompiler","compileString"]
["callee","\\Laminas\\Escaper\\Escaper","escapeHtmlAttr"]
["callee","\\Laminas\\Escaper\\Escaper","escapeJs"]
["callee","\\Laminas\\View\\Helper\\HeadScript","setScript"]
["callee","\\Laminas\\View\\Helper\\InlineScript","appendScript"]
["callee","\\Latte\\Engine","renderToString"]
["callee","\\Magento\\Framework\\App\\Response\\Http","appendBody"]
["callee","\\PharData","addFromString"]
["callee","\\PharData","buildFromDirectory"]
["callee","\\Redis","rawCommand"]
["callee","\\SQLite3","escapeString"]
["callee","\\SQLite3","querySingle"]
["callee","\\Symfony\\Component\\Process\\Process","fromShellCommandline"]
["callee","\\XSLTProcessor","importStylesheet"]
["callee","\\ZipArchive","addFile"]
["callee","\\ZipArchive","extractTo"]
["callee","\\mysqli","escape_string"]
["callee","\\yii\\db\\Command","setSql"]
["callee","archive/zip","OpenReader"]
["callee","cn.hutool.core.util.RuntimeUtil","execForLines"]
["callee","cn.hutool.core.util.RuntimeUtil","execForStr"]
["callee","cn.hutool.http.HttpRequest","post"]
["callee","com.alipay.common.security.util.secutils.cmd.AlipayCmdChecker","hookStart"]
["callee","com.alipay.common.security.util.secutils.cmd.CmdParameterChecker","checkCmdParameter"]
["callee","com.fasterxml.jackson.databind.ObjectMapper","readValue"]
["callee","com.github.mustachejava.DefaultMustacheFactory","compile"]
["callee","com.github.mustachejava.MustacheFactory","compile"]
["callee","com.google.protobuf.Value","getStringValue"]
["callee","com.hubspot.jinjava.Jinjava","render"]
["callee","com.mitchellbosecke.pebble.PebbleEngine","getLiteralTemplate"]
["callee","com.querydsl.core.types.dsl.Expressions","booleanTemplate"]
["callee","com.querydsl.core.types.dsl.Expressions","stringTemplate"]
["callee","com.squareup.okhttp.Call","execute"]
["callee","com.sun.rowset.JdbcRowSetImpl","setDataSourceName"]
["callee","com.thoughtworks.xstream.XStream","fromXML"]
["callee","connect.StreamingHandlerConn","RequestHeader"]
["callee","crypto/tls.Config","InsecureSkipVerify"]
["callee","echo.Context","FileFS"]
["callee","echo.Context","HTMLBlob"]
["callee","echo.Context","QueryParam"]
["callee","encoding/gob","Decode"]
["callee","encoding/hex","EncodeToString"]
["callee","encoding/json","Unmarshal"]
["callee","encoding/xml","Unmarshal"]
["callee","fmt","Fprint"]
["callee","fmt","Fprintf"]
["callee","freemarker.cache.StringTemplateLoader","putTemplate"]
["callee","freemarker.template.Configuration","getTemplate"]
["callee","freemarker.template.Template","Template"]
["callee","freemarker.template.Template","process"]
["callee","gdb.Core","DoCommit"]
["callee","gdb.Core","DoExec"]
["callee","gdb.Core","DoPrepare"]
["callee","gdb.Core","DoQuery"]
["callee","gdb.Core","GetScan"]
["callee","gdb.Core","GetStruct"]
["callee","gdb.Core","GetStructs"]
["callee","gdb.DB","DoCommit"]
["callee","gdb.DB","DoExec"]
["callee","gdb.DB","DoPrepare"]
["callee","gdb.DB","DoQuery"]
["callee","gdb.DB","Exec"]
["callee","gdb.DB","GetAll"]
["callee","gdb.DB","GetArray"]
["callee","gdb.DB","GetCount"]
["callee","gdb.DB","GetOne"]
["callee","gdb.DB","GetScan"]
["callee","gdb.DB","GetStruct"]
["callee","gdb.DB","GetStructs"]
["callee","gdb.DB","GetValue"]
["callee","gdb.DB","Prepare"]
["callee","gdb.DB","Query"]
["callee","gdb.DB","Raw"]
["callee","gdb.TX","DoCommit"]
["callee","gdb.TX","DoExec"]
["callee","gdb.TX","DoPrepare"]
["callee","gdb.TX","DoQuery"]
["callee","gdb.TX","GetScan"]
["callee","gdb.TX","GetStruct"]
["callee","gdb.TX","GetStructs"]
["callee","github.com/alessio/shellescape","QuoteCommand"]
["callee","github.com/gin-gonic/gin.Context","AsciiJSON"]
["callee","github.com/gin-gonic/gin.Context","Data"]
["callee","github.com/gin-gonic/gin.Context","File"]
["callee","github.com/gin-gonic/gin.Context","FileAttachment"]
["callee","github.com/gin-gonic/gin.Context","FileFromFS"]
["callee","github.com/gin-gonic/gin.Context","HTML"]
["callee","github.com/gin-gonic/gin.Context","JSON"]
["callee","github.com/gin-gonic/gin.Context","JSONP"]
["callee","github.com/gin-gonic/gin.Context","PureJSON"]
["callee","github.com/gin-gonic/gin.Context","Redirect"]
["callee","github.com/gin-gonic/gin.Context","String"]
["callee","github.com/gin-gonic/gin.Context","XML"]
["callee","github.com/gin-gonic/gin.Context","YAML"]
["callee","github.com/go-ldap/ldap/v3","EscapeDN"]
["callee","github.com/go-ldap/ldap/v3","EscapeFilter"]
["callee","github.com/go-ldap/ldap/v3","NewAddRequest"]
["callee","github.com/go-ldap/ldap/v3","NewModifyRequest"]
["callee","github.com/gofiber/fiber/v2.Ctx","Redirect"]
["callee","github.com/gorilla/mux","Vars"]
["callee","github.com/kballard/go-shellquote","Join"]
["callee","github.com/labstack/echo.Context","HTML"]
["callee","github.com/labstack/echo.Context","JSON"]
["callee","github.com/labstack/echo.Context","Render"]
["callee","github.com/labstack/echo/v4.Context","Redirect"]
["callee","github.com/lib/pq","QuoteIdentifier"]
["callee","github.com/lib/pq","QuoteLiteral"]
["callee","github.com/rs/zerolog","Msgf"]
["callee","github.com/rs/zerolog","Printf"]
["callee","github.com/sirupsen/logrus","Infof"]
["callee","github.com/spf13/viper","GetString"]
["callee","go.uber.org/zap","S().Infof"]
["callee","go/parser","ParseExpr"]
["callee","go/parser","ParseExprFrom"]
["callee","google.golang.org/grpc","SendHeader"]
["callee","google.golang.org/grpc","SetHeader"]
["callee","google.golang.org/grpc/metadata","FromIncomingContext"]
["callee","google.golang.org/grpc/metadata","NewOutgoingContext"]
["callee","google.golang.org/protobuf/proto","Unmarshal"]
["callee","gopkg.in/yaml.v2","Unmarshal"]
["callee","gopkg.in/yaml.v3","Unmarshal"]
["callee","graphql.schema.DataFetchingEnvironment","getArgument"]
["callee","groovy.lang.GroovyShell","evaluate"]
["callee","groovy.lang.GroovyShell","run"]
["callee","groovy.util.Eval","me"]
["callee","grpc.ServerStream","RecvMsg"]
["callee","html","EscapeString"]
["callee","html/template","Execute"]
["callee","html/template","HTML"]
["callee","html/template","HTMLAttr"]
["callee","html/template","HTMLEscaper"]
["callee","html/template","JS"]
["callee","html/template","URL"]
["callee","http","ParseCookie"]
["callee","http","ServeFile"]
["callee","http.Header","Get"]
["callee","http.Header","Values"]
["callee","io","WriteString"]
["callee","io.ebean.Database","sqlQuery"]
["callee","io.ebean.Database","sqlUpdate"]
["callee","io.javalin.http.Context","bodyAsBytes"]
["callee","io.javalin.http.Context","formParam"]
["callee","io.micronaut.http.HttpRequest","getPath"]
["callee","io.netty.handler.codec.http.HttpHeaders","getAsString"]
["callee","io.netty.handler.codec.http.HttpRequest","uri"]
["callee","io.pebbletemplates.pebble.PebbleEngine","getLiteralTemplate"]
["callee","io.undertow.server.HttpServerExchange","getRelativePath"]
["callee","io.undertow.server.HttpServerExchange","getRequestPath"]
["callee","io.vertx.core.http.HttpServerRequest","getFormAttribute"]
["callee","io.vertx.core.http.HttpServerRequest","getParam"]
["callee","io.vertx.ext.web.RoutingContext","getBodyAsString"]
["callee","io.vertx.ext.web.RoutingContext","pathParam"]
["callee","io/fs","ReadFile"]
["callee","io/ioutil","ReadFile"]
["callee","ioutil","ReadAll"]
["callee","jakarta.el.ELProcessor","eval"]
["callee","jakarta.el.ExpressionFactory","createValueExpression"]
["callee","jakarta.el.ValueExpression","getValue"]
["callee","jakarta.jms.TextMessage","getText"]
["callee","jakarta.persistence.EntityManager","createNativeQuery"]
["callee","jakarta.persistence.EntityManager","createQuery"]
["callee","jakarta.servlet.http.Cookie","getValue"]
["callee","jakarta.servlet.http.HttpServletRequest","getHeader"]
["callee","jakarta.servlet.http.HttpServletRequest","getParameter"]
["callee","jakarta.servlet.http.HttpServletRequest","getParameterValues"]
["callee","jakarta.servlet.http.HttpServletRequest","getQueryString"]
["callee","jakarta.servlet.http.HttpServletRequest","getReader"]
["callee","jakarta.servlet.http.HttpServletRequest","getRequestURI"]
["callee","jakarta.servlet.http.HttpServletRequest","getRequestedSessionId"]
["callee","jakarta.servlet.http.HttpServletRequest","getServletPath"]
["callee","jakarta.servlet.http.HttpServletResponse","addCookie"]
["callee","jakarta.servlet.http.HttpServletResponse","addHeader"]
["callee","jakarta.servlet.http.HttpServletResponse","sendRedirect"]
["callee","jakarta.servlet.http.HttpServletResponse","setHeader"]
["callee","jakarta.ws.rs.core.HttpHeaders","getHeaderString"]
["callee","jakarta.ws.rs.core.HttpHeaders","getRequestHeader"]
["callee","jakarta.ws.rs.core.Response","seeOther"]
["callee","jakarta.ws.rs.core.Response","temporaryRedirect"]
["callee","jakarta.ws.rs.core.Response.ResponseBuilder","location"]
["callee","jakarta.ws.rs.core.UriInfo","getPathParameters"]
["callee","jakarta.ws.rs.core.UriInfo","getQueryParameters"]
["callee","jakarta.xml.bind.Unmarshaller","unmarshal"]
["callee","java.io.FileInputStream","FileInputStream"]
["callee","java.io.FileOutputStream","FileOutputStream"]
["callee","java.io.FileReader","FileReader"]
["callee","java.io.FileWriter","FileWriter"]
["callee","java.io.PrintWriter","format"]
["callee","java.io.PrintWriter","print"]
["callee","java.io.RandomAccessFile","RandomAccessFile"]
["callee","java.lang.ClassLoader","loadClass"]
["callee","java.lang.Integer","parseInt"]
["callee","java.lang.Math","random"]
["callee","java.lang.ProcessBuilder","ProcessBuilder"]
["callee","java.lang.ProcessBuilder","command"]
["callee","java.lang.Runtime","exec"]
["callee","java.lang.String","replaceFirst"]
["callee","java.lang.System","getenv"]
["callee","java.lang.System","loadLibrary"]
["callee","java.lang.reflect.Method","invoke"]
["callee","java.net.HttpURLConnection","openConnection"]
["callee","java.net.URI","getRawQuery"]
["callee","java.net.URL","URL"]
["callee","java.net.URL","openConnection"]
["callee","java.net.URL","openStream"]
["callee","java.net.URLClassLoader","newInstance"]
["callee","java.net.URLEncoder","encode"]
["callee","java.net.http.HttpClient","send"]
["callee","java.net.http.HttpRequest","newBuilder"]
["callee","java.net.http.HttpRequest.Builder","uri"]
["callee","java.nio.file.Files","copy"]
["callee","java.nio.file.Files","createDirectories"]
["callee","java.nio.file.Files","createDirectory"]
["callee","java.nio.file.Files","createLink"]
["callee","java.nio.file.Files","createSymbolicLink"]
["callee","java.nio.file.Files","delete"]
["callee","java.nio.file.Files","deleteIfExists"]
["callee","java.nio.file.Files","move"]
["callee","java.nio.file.Files","newBufferedReader"]
["callee","java.nio.file.Files","newBufferedWriter"]
["callee","java.nio.file.Files","newByteChannel"]
["callee","java.nio.file.Files","newInputStream"]
["callee","java.nio.file.Files","newOutputStream"]
["callee","java.nio.file.Files","readAllBytes"]
["callee","java.nio.file.Files","readAllLines"]
["callee","java.nio.file.Files","readAttributes"]
["callee","java.nio.file.Files","readString"]
["callee","java.nio.file.Files","readSymbolicLink"]
["callee","java.nio.file.Files","setAttribute"]
["callee","java.nio.file.Files","setPosixFilePermissions"]
["callee","java.nio.file.Files","write"]
["callee","java.nio.file.Files","writeString"]
["callee","java.security.MessageDigest","getInstance"]
["callee","java.sql.Connection","nativeSQL"]
["callee","java.sql.Connection","prepareCall"]
["callee","java.sql.Connection","prepareStatement"]
["callee","java.sql.Statement","addBatch"]
["callee","java.sql.Statement","execute"]
["callee","java.sql.Statement","executeLargeUpdate"]
["callee","java.sql.Statement","executeQuery"]
["callee","java.sql.Statement","executeUpdate"]
["callee","java.util.Random","Random"]
["callee","java.util.jar.JarEntry","getName"]
["callee","java.util.regex.Matcher","quoteReplacement"]
["callee","java.util.regex.Pattern","compile"]
["callee","java.util.zip.ZipEntry","getName"]
["callee","javax.crypto.Cipher","getInstance"]
["callee","javax.crypto.spec.GCMParameterSpec","GCMParameterSpec"]
["callee","javax.crypto.spec.IvParameterSpec","IvParameterSpec"]
["callee","javax.crypto.spec.PBEKeySpec","PBEKeySpec"]
["callee","javax.crypto.spec.PBEParameterSpec","PBEParameterSpec"]
["callee","javax.crypto.spec.SecretKeySpec","SecretKeySpec"]
["callee","javax.el.ELProcessor","eval"]
["callee","javax.el.ExpressionFactory","createValueExpression"]
["callee","javax.el.ValueExpression","getValue"]
["callee","javax.naming.Context","lookup"]
["callee","javax.naming.Context","lookupLink"]
["callee","javax.naming.InitialContext","lookup"]
["callee","javax.naming.directory.DirContext","getAttributes"]
["callee","javax.naming.directory.DirContext","lookup"]
["callee","javax.naming.directory.DirContext","search"]
["callee","javax.naming.directory.InitialDirContext","lookup"]
["callee","javax.naming.directory.InitialDirContext","search"]
["callee","javax.naming.ldap.InitialLdapContext","lookup"]
["callee","javax.naming.ldap.InitialLdapContext","search"]
["callee","javax.naming.ldap.LdapContext","lookup"]
["callee","javax.naming.ldap.LdapContext","search"]
["callee","javax.net.ssl.HostnameVerifier","verify"]
["callee","javax.net.ssl.SSLContext","getInstance"]
["callee","javax.net.ssl.X509TrustManager","checkServerTrusted"]
["callee","javax.persistence.EntityManager","createNativeQuery"]
["callee","javax.persistence.EntityManager","createQuery"]
["callee","javax.script.Invocable","invokeFunction"]
["callee","javax.script.ScriptEngine","eval"]
["callee","javax.servlet.http.HttpServletRequest","getCookies"]
["callee","javax.servlet.http.HttpServletRequest","getHeader"]
["callee","javax.servlet.http.HttpServletRequest","getParameter"]
["callee","javax.servlet.http.HttpServletRequest","getParameterValues"]
["callee","javax.servlet.http.HttpServletRequest","getPathInfo"]
["callee","javax.servlet.http.HttpServletRequest","getQueryString"]
["callee","javax.servlet.http.HttpServletRequest","getReader"]
["callee","javax.servlet.http.HttpServletRequest","getRequestURI"]
["callee","javax.servlet.http.HttpServletResponse","addCookie"]
["callee","javax.servlet.http.HttpServletResponse","addHeader"]
["callee","javax.servlet.http.HttpServletResponse","sendRedirect"]
["callee","javax.servlet.http.HttpServletResponse","setHeader"]
["callee","javax.servlet.jsp.JspWriter","append"]
["callee","javax.servlet.jsp.JspWriter","println"]
["callee","javax.ws.rs.core.HttpHeaders","getHeaderString"]
["callee","javax.ws.rs.core.HttpHeaders","getRequestHeader"]
["callee","javax.ws.rs.core.Response","seeOther"]
["callee","javax.ws.rs.core.Response","temporaryRedirect"]
["callee","javax.ws.rs.core.Response.ResponseBuilder","location"]
["callee","javax.ws.rs.core.UriInfo","getPathParameters"]
["callee","javax.ws.rs.core.UriInfo","getQueryParameters"]
["callee","javax.xml.parsers.DocumentBuilder","parse"]
["callee","javax.xml.parsers.SAXParser","parse"]
["callee","javax.xml.stream.XMLInputFactory","createXMLEventReader"]
["callee","javax.xml.stream.XMLInputFactory","createXMLStreamReader"]
["callee","javax.xml.transform.Transformer","transform"]
["callee","javax.xml.transform.TransformerFactory","newTemplates"]
["callee","javax.xml.transform.TransformerFactory","newTransformer"]
["callee","javax.xml.validation.SchemaFactory","newSchema"]
["callee","javax.xml.validation.Validator","validate"]
["callee","javax.xml.ws.WebServiceContext","getMessageContext"]
["callee","log","Printf"]
["callee","mysqli","multi_query"]
["callee","mysqli","prepare"]
["callee","mysqli","query"]
["callee","mysqli","real_escape_string"]
["callee","mysqli","real_query"]
["callee","net","Dial"]
["callee","net","DialTimeout"]
["callee","net","Listen"]
["callee","net","ListenPacket"]
["callee","net","LookupHost"]
["callee","net","ResolveIPAddr"]
["callee","net","ResolveTCPAddr"]
["callee","net","ResolveUDPAddr"]
["callee","net/http","Error"]
["callee","net/http","NewFileTransport"]
["callee","net/http","NewRequestWithContext"]
["callee","net/http","PostForm"]
["callee","net/http","Redirect"]
["callee","net/http","ServeFileFS"]
["callee","net/http.Header","Add"]
["callee","net/http.Header","Set"]
["callee","net/http.ResponseWriter","Write"]
["callee","net/url","PathEscape"]
["callee","net/url","QueryEscape"]
["callee","ognl.Ognl","getValue"]
["callee","ognl.Ognl","parseExpression"]
["callee","ognl.Ognl","setValue"]
["callee","okhttp3.Request.Builder","url"]
["callee","org.apache.commons.codec.digest.DigestUtils","md5Hex"]
["callee","org.apache.commons.codec.digest.DigestUtils","sha1Hex"]
["callee","org.apache.commons.compress.archivers.ArchiveEntry","getName"]
["callee","org.apache.commons.compress.archivers.examples.Expander","expand"]
["callee","org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry","getName"]
["callee","org.apache.commons.compress.archivers.tar.TarArchiveEntry","getName"]
["callee","org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream","putArchiveEntry"]
["callee","org.apache.commons.exec.CommandLine","addArgument"]
["callee","org.apache.commons.exec.CommandLine","parse"]
["callee","org.apache.commons.io.FileUtils","copyInputStreamToFile"]
["callee","org.apache.commons.io.FilenameUtils","getName"]
["callee","org.apache.commons.jexl3.JexlEngine","createExpression"]
["callee","org.apache.commons.jexl3.JexlEngine","createScript"]
["callee","org.apache.commons.jexl3.JexlExpression","evaluate"]
["callee","org.apache.commons.jexl3.JexlScript","execute"]
["callee","org.apache.commons.text.StringEscapeUtils","escapeHtml3"]
["callee","org.apache.commons.text.StringEscapeUtils","escapeHtml4"]
["callee","org.apache.commons.text.StringEscapeUtils","escapeXml10"]
["callee","org.apache.commons.text.StringEscapeUtils","escapeXml11"]
["callee","org.apache.hc.client5.http.classic.methods.HttpGet","HttpGet"]
["callee","org.apache.hc.client5.http.classic.methods.HttpPost","HttpPost"]
["callee","org.apache.hc.client5.http.classic.methods.HttpUriRequestBase","HttpUriRequestBase"]
["callee","org.apache.hc.client5.http.fluent.Request","get"]
["callee","org.apache.http.client.methods.HttpGet","HttpGet"]
["callee","org.apache.http.client.methods.HttpPost","HttpPost"]
["callee","org.apache.http.impl.client.CloseableHttpClient","execute"]
["callee","org.apache.kafka.clients.consumer.ConsumerRecord","value"]
["callee","org.apache.velocity.app.Velocity","evaluate"]
["callee","org.apache.velocity.app.Velocity","mergeTemplate"]
["callee","org.apache.velocity.app.VelocityEngine","evaluate"]
["callee","org.apache.velocity.app.VelocityEngine","mergeTemplate"]
["callee","org.apache.wicket.util.string.Strings","escapeMarkup"]
["callee","org.dom4j.DocumentHelper","parseText"]
["callee","org.dom4j.io.SAXReader","read"]
["callee","org.glassfish.jersey.server.ContainerRequest","readEntity"]
["callee","org.hibernate.Session","createMutationQuery"]
["callee","org.hibernate.Session","createNativeQuery"]
["callee","org.hibernate.Session","createQuery"]
["callee","org.hibernate.Session","createSQLQuery"]
["callee","org.hibernate.Session","createSelectionQuery"]
["callee","org.jdbi.v3.core.Handle","createScript"]
["callee","org.jdbi.v3.core.Handle","createUpdate"]
["callee","org.jdom.input.SAXBuilder","build"]
["callee","org.jdom2.input.SAXBuilder","build"]
["callee","org.jooq.DSLContext","fetchOne"]
["callee","org.jooq.DSLContext","fetchValue"]
["callee","org.jooq.DSLContext","resultQuery"]
["callee","org.jsoup.nodes.Element","html"]
["callee","org.jsoup.nodes.Entities","escape"]
["callee","org.jtwig.JtwigTemplate","inlineTemplate"]
["callee","org.mozilla.javascript.Context","compileFunction"]
["callee","org.mozilla.javascript.Context","evaluateString"]
["callee","org.mvel2.MVEL","compileExpression"]
["callee","org.mvel2.MVEL","eval"]
["callee","org.mvel2.MVEL","evalToBoolean"]
["callee","org.mvel2.MVEL","evalToString"]
["callee","org.mvel2.MVEL","executeExpression"]
["callee","org.owasp.encoder.Encode","forHtml"]
["callee","org.owasp.encoder.Encode","forHtmlAttribute"]
["callee","org.owasp.encoder.Encode","forHtmlContent"]
["callee","org.owasp.encoder.Encode","forHtmlUnquotedAttribute"]
["callee","org.owasp.encoder.Encode","forJavaScript"]
["callee","org.owasp.encoder.Encode","forJavaScriptAttribute"]
["callee","org.owasp.encoder.Encode","forJavaScriptBlock"]
["callee","org.owasp.encoder.Encode","forXmlAttribute"]
["callee","org.owasp.encoder.Encode","forXmlContent"]
["callee","org.owasp.esapi.Encoder","encodeForHTML"]
["callee","org.owasp.esapi.Encoder","encodeForHTMLAttribute"]
["callee","org.owasp.esapi.Encoder","encodeForJavaScript"]
["callee","org.owasp.esapi.Encoder","encodeForLDAP"]
["callee","org.owasp.esapi.Encoder","encodeForXML"]
["callee","org.owasp.esapi.Encoder","encodeForXMLAttribute"]
["callee","org.restlet.Request","getEntityAsText"]
["callee","org.springframework.core.io.FileSystemResource","FileSystemResource"]
["callee","org.springframework.core.io.UrlResource","UrlResource"]
["callee","org.springframework.data.mongodb.core.MongoTemplate","executeCommand"]
["callee","org.springframework.expression.Expression","getValue"]
["callee","org.springframework.expression.Expression","setValue"]
["callee","org.springframework.expression.ExpressionParser","parseExpression"]
["callee","org.springframework.expression.spel.standard.SpelExpression","getValue"]
["callee","org.springframework.expression.spel.standard.SpelExpression","setValue"]
["callee","org.springframework.expression.spel.standard.SpelExpressionParser","parseExpression"]
["callee","org.springframework.http.HttpHeaders","add"]
["callee","org.springframework.http.HttpHeaders","getFirst"]
["callee","org.springframework.http.HttpHeaders","set"]
["callee","org.springframework.http.HttpHeaders","setLocation"]
["callee","org.springframework.http.ResponseEntity.BodyBuilder","body"]
["callee","org.springframework.http.ResponseEntity.BodyBuilder","location"]
["callee","org.springframework.http.ResponseEntity.HeadersBuilder","location"]
["callee","org.springframework.http.server.reactive.ServerHttpRequest","getHeaders"]
["callee","org.springframework.http.server.reactive.ServerHttpRequest","getQueryParams"]
["callee","org.springframework.jdbc.core.JdbcTemplate","batchUpdate"]
["callee","org.springframework.jdbc.core.JdbcTemplate","execute"]
["callee","org.springframework.jdbc.core.JdbcTemplate","query"]
["callee","org.springframework.jdbc.core.JdbcTemplate","queryForList"]
["callee","org.springframework.jdbc.core.JdbcTemplate","queryForObject"]
["callee","org.springframework.jdbc.core.JdbcTemplate","queryForRowSet"]
["callee","org.springframework.jdbc.core.JdbcTemplate","update"]
["callee","org.springframework.jndi.JndiTemplate","lookup"]
["callee","org.springframework.ldap.core.LdapTemplate","authenticate"]
["callee","org.springframework.ldap.core.LdapTemplate","lookupContext"]
["callee","org.springframework.ldap.core.LdapTemplate","search"]
["callee","org.springframework.ldap.core.LdapTemplate","searchForObject"]
["callee","org.springframework.ldap.support.LdapEncoder","filterEncode"]
["callee","org.springframework.ldap.support.LdapEncoder","nameEncode"]
["callee","org.springframework.web.client.RestTemplate","exchange"]
["callee","org.springframework.web.client.RestTemplate","getForEntity"]
["callee","org.springframework.web.client.RestTemplate","getForObject"]
["callee","org.springframework.web.client.RestTemplate","postForObject"]
["callee","org.springframework.web.cors.CorsConfiguration","addAllowedOrigin"]
["callee","org.springframework.web.cors.CorsConfiguration","setAllowCredentials"]
["callee","org.springframework.web.multipart.MultipartFile","getOriginalFilename"]
["callee","org.springframework.web.reactive.function.client.WebClient.RequestHeadersUriSpec","uri"]
["callee","org.springframework.web.reactive.function.client.WebClient.UriSpec","uri"]
["callee","org.springframework.web.servlet.ModelAndView","ModelAndView"]
["callee","org.springframework.web.servlet.ModelAndView","org.springframework.web.servlet.ModelAndView"]
["callee","org.springframework.web.servlet.view.RedirectView","RedirectView"]
["callee","org.springframework.web.servlet.view.RedirectView","org.springframework.web.servlet.view.RedirectView"]
["callee","org.springframework.web.servlet.view.RedirectView","setUrl"]
["callee","org.springframework.web.util.HtmlUtils","htmlEscape"]
["callee","org.springframework.web.util.HtmlUtils","htmlEscapeDecimal"]
["callee","org.springframework.web.util.HtmlUtils","htmlEscapeHex"]
["callee","org.springframework.web.util.ServletRequestUtils","getStringParameter"]
["callee","org.thymeleaf.ITemplateEngine","process"]
["callee","org.thymeleaf.TemplateEngine","process"]
["callee","org.thymeleaf.spring5.SpringTemplateEngine","process"]
["callee","org.thymeleaf.spring6.SpringTemplateEngine","process"]
["callee","org.unbescape.html.HtmlEscape","escapeHtml4Xml"]
["callee","org.unbescape.html.HtmlEscape","escapeHtml5"]
["callee","org.unbescape.html.HtmlEscape","escapeHtml5Xml"]
["callee","org.xml.sax.XMLReader","parse"]
["callee","org.yaml.snakeyaml.Yaml","loadAll"]
["callee","org.yaml.snakeyaml.Yaml","loadAs"]
["callee","org.yaml.snakeyaml.constructor.SafeConstructor","SafeConstructor"]
["callee","os","Chdir"]
["callee","os","Chmod"]
["callee","os","Chown"]
["callee","os","Chtimes"]
["callee","os","Create"]
["callee","os","CreateTemp"]
["callee","os","Getenv"]
["callee","os","Lchown"]
["callee","os","Link"]
["callee","os","Lstat"]
["callee","os","Mkdir"]
["callee","os","MkdirAll"]
["callee","os","MkdirTemp"]
["callee","os","Open"]
["callee","os","OpenFile"]
["callee","os","OpenInRoot"]
["callee","os","OpenRoot"]
["callee","os","ReadDir"]
["callee","os","ReadFile"]
["callee","os","Readlink"]
["callee","os","Remove"]
["callee","os","RemoveAll"]
["callee","os","Rename"]
["callee","os","Stat"]
["callee","os","Symlink"]
["callee","os","Truncate"]
["callee","os","WriteFile"]
["callee","os/exec","Command"]
["callee","os/exec","CommandContext"]
["callee","os/exec","LookPath"]
["callee","path/filepath","EvalSymlinks"]
["callee","path/filepath","Glob"]
["callee","path/filepath","Walk"]
["callee","path/filepath","WalkDir"]
["callee","play.mvc.Http.Request","host"]
["callee","pulsar.Message","Payload"]
["callee","regexp","Compile"]
["callee","regexp","MatchString"]
["callee","regexp","MustCompile"]
["callee","regexp","QuoteMeta"]
["callee","strconv","FormatBool"]
["callee","strconv","FormatFloat"]
["callee","strconv","FormatInt"]
["callee","strconv","FormatUint"]
["callee","strconv","Itoa"]
["callee","strconv","Quote"]
["callee","strconv","QuoteRune"]
["callee","strconv","QuoteRuneToASCII"]
["callee","strconv","QuoteToASCII"]
["callee","strconv","QuoteToGraphic"]
["callee","syscall","Access"]
["callee","syscall","Chroot"]
["callee","syscall","Exec"]
["callee","syscall","ForkExec"]
["callee","syscall","Mkfifo"]
["callee","syscall","Mknod"]
["callee","syscall","Rmdir"]
["callee","syscall","StartProcess"]
["callee","syscall","Unlink"]
["callee","text/template","Execute"]
["callee","text/template","HTMLEscapeString"]
["callee","text/template","JSEscapeString"]
["callee","text/template","JSEscaper"]
["callee","text/template","ParseFS"]
["callee","text/template","ParseFiles"]
["callee","text/template","ParseGlob"]
["callee","text/template","URLQueryEscaper"]
["callee","url.Values","Get"]
["callee","wpdb","get_results"]
["callee","wpdb","get_var"]
["callee","wpdb","query"]
["sanitizer","Bun.escapeHTML"]
["sanitizer","DOMPurify.sanitize"]
["sanitizer","EncodeToString"]
["sanitizer","EscapeDN"]
["sanitizer","EscapeFilter"]
["sanitizer","EscapeString"]
["sanitizer","FormatBool"]
["sanitizer","FormatFloat"]
["sanitizer","FormatInt"]
["sanitizer","FormatUint"]
["sanitizer","HTMLEscapeString"]
["sanitizer","HTMLEscaper"]
["sanitizer","Handlebars.escapeExpression"]
["sanitizer","Itoa"]
["sanitizer","JSEscapeString"]
["sanitizer","JSEscaper"]
["sanitizer","Join"]
["sanitizer","Mustache.escape"]
["sanitizer","Number"]
["sanitizer","PathEscape"]
["sanitizer","Pattern.quote"]
["sanitizer","QueryEscape"]
["sanitizer","Quote"]
["sanitizer","QuoteCommand"]
["sanitizer","QuoteIdentifier"]
["sanitizer","QuoteLiteral"]
["sanitizer","QuoteMeta"]
["sanitizer","QuoteRune"]
["sanitizer","QuoteRuneToASCII"]
["sanitizer","QuoteToASCII"]
["sanitizer","QuoteToGraphic"]
["sanitizer","RegExp.escape"]
["sanitizer","SafeConstructor"]
["sanitizer","Sanitize"]
["sanitizer","URLQueryEscaper"]
["sanitizer","_.escape"]
["sanitizer","absint"]
["sanitizer","addslashes"]
["sanitizer","agentWhiteList.includes"]
["sanitizer","base64_encode"]
["sanitizer","basename"]
["sanitizer","bin2hex"]
["sanitizer","bleach.clean"]
["sanitizer","bottle.html_escape"]
["sanitizer","bs4.dammit.EntitySubstitution.substitute_html"]
["sanitizer","bs4.dammit.EntitySubstitution.substitute_xml"]
["sanitizer","checkCmdParameter"]
["sanitizer","ctype_alnum"]
["sanitizer","ctype_alpha"]
["sanitizer","ctype_digit"]
["sanitizer","dechex"]
["sanitizer","dirname"]
["sanitizer","django.template.defaultfilters.escape_filter"]
["sanitizer","django.template.defaultfilters.force_escape"]
["sanitizer","django.utils.html.conditional_escape"]
["sanitizer","django.utils.html.escape"]
["sanitizer","django.utils.html.escapejs"]
["sanitizer","django.utils.html.json_script"]
["sanitizer","e"]
["sanitizer","encode"]
["sanitizer","encodeForHTML"]
["sanitizer","encodeForHTMLAttribute"]
["sanitizer","encodeForJavaScript"]
["sanitizer","encodeForLDAP"]
["sanitizer","encodeForXML"]
["sanitizer","encodeForXMLAttribute"]
["sanitizer","encodeURIComponent"]
["sanitizer","entities.encodeHTML"]
["sanitizer","entities.encodeNonAsciiHTML"]
["sanitizer","entities.encodeXML"]
["sanitizer","entities.escapeText"]
["sanitizer","entities.escapeUTF8"]
["sanitizer","esc"]
["sanitizer","esc_attr"]
["sanitizer","esc_html"]
["sanitizer","esc_js"]
["sanitizer","esc_textarea"]
["sanitizer","esc_xml"]
["sanitizer","escape"]
["sanitizer","escapeHtml"]
["sanitizer","escapeHtml3"]
["sanitizer","escapeHtml4"]
["sanitizer","escapeHtml4Xml"]
["sanitizer","escapeHtml5"]
["sanitizer","escapeHtml5Xml"]
["sanitizer","escapeHtmlAttr"]
["sanitizer","escapeJs"]
["sanitizer","escapeMarkup"]
["sanitizer","escapeSql"]
["sanitizer","escapeString"]
["sanitizer","escapeXml10"]
["sanitizer","escapeXml11"]
["sanitizer","escape_string"]
["sanitizer","escapeshellarg"]
["sanitizer","escapeshellcmd"]
["sanitizer","filterEncode"]
["sanitizer","filter_input"]
["sanitizer","filter_var"]
["sanitizer","floatval"]
["sanitizer","forHtml"]
["sanitizer","forHtmlAttribute"]
["sanitizer","forHtmlContent"]
["sanitizer","forHtmlUnquotedAttribute"]
["sanitizer","forJavaScript"]
["sanitizer","forJavaScriptAttribute"]
["sanitizer","forJavaScriptBlock"]
["sanitizer","forXmlAttribute"]
["sanitizer","forXmlContent"]
["sanitizer","fromString"]
["sanitizer","getName"]
["sanitizer","getSecureASTCustomizer"]
["sanitizer","glob.escape"]
["sanitizer","h"]
["sanitizer","he.encode"]
["sanitizer","he.escape"]
["sanitizer","hookStart"]
["sanitizer","html.escape"]
["sanitizer","htmlEntities.encode"]
["sanitizer","htmlEscape"]
["sanitizer","htmlEscapeDecimal"]
["sanitizer","htmlEscapeHex"]
["sanitizer","htmlEscaper.escape"]
["sanitizer","htmlentities"]
["sanitizer","htmlspecialchars"]
["sanitizer","intval"]
["sanitizer","is_numeric"]
["sanitizer","jinja2.filters.do_forceescape"]
["sanitizer","json_encode"]
["sanitizer","ldap3.utils.conv.escape_filter_chars"]
["sanitizer","ldap3.utils.dn.escape_rdn"]
["sanitizer","ldap_escape"]
["sanitizer","libxml_disable_entity_loader"]
["sanitizer","lodash.escape"]
["sanitizer","lodash.toSafeInteger"]
["sanitizer","mako.filters.html_entities_escape"]
["sanitizer","mako.filters.html_escape"]
["sanitizer","mako.filters.xml_escape"]
["sanitizer","markupsafe.Markup.escape"]
["sanitizer","markupsafe.escape"]
["sanitizer","markupsafe.escape_silent"]
["sanitizer","mistune.escape"]
["sanitizer","mistune.safe_entity"]
["sanitizer","mongoose.sanitizeFilter"]
["sanitizer","mysqli_real_escape_string"]
["sanitizer","nameEncode"]
["sanitizer","nh3.clean"]
["sanitizer","nh3.clean_text"]
["sanitizer","nunjucks.lib.escape"]
["sanitizer","parseInt"]
["sanitizer","parseLong"]
["sanitizer","path.basename"]
["sanitizer","path.posix.basename"]
["sanitizer","path.win32.basename"]
["sanitizer","pgFormat.ident"]
["sanitizer","pgFormat.literal"]
["sanitizer","pg_escape_identifier"]
["sanitizer","pg_escape_literal"]
["sanitizer","pg_escape_string"]
["sanitizer","preg_replace"]
["sanitizer","querystring.escape"]
["sanitizer","querystring.stringify"]
["sanitizer","quote"]
["sanitizer","quoteIdentifier"]
["sanitizer","quoteReplacement"]
["sanitizer","rawurlencode"]
["sanitizer","re.escape"]
["sanitizer","real_escape_string"]
["sanitizer","realpath"]
["sanitizer","regex.escape"]
["sanitizer","sanitizeHtml"]
["sanitizer","sequelize.escape"]
["sanitizer","shlex.quote"]
["sanitizer","sqlstring.escape"]
["sanitizer","sqlstring.escapeId"]
["sanitizer","str_replace"]
["sanitizer","strip_tags"]
["sanitizer","strlen"]
["sanitizer","tornado.escape.xhtml_escape"]
["sanitizer","urlencode"]
["sanitizer","util.stripVTControlCharacters"]
["sanitizer","validateTaint"]
["sanitizer","validator.escape"]
["sanitizer","validator.stripLow"]
["sanitizer","wp_kses_data"]
["sanitizer","wp_kses_post"]
["sanitizer","xml.sax.saxutils.escape"]
["sanitizer","xml.sax.saxutils.quoteattr"]
["sanitizer","xss"]
["sanitizer","xss.escapeAttrValue"]
["sanitizer","xss.escapeHtml"]
["sanitizer-id","JAXRS_SANITIZER_FILENAME_GET_NAME"]
["sanitizer-id","JAXRS_SANITIZER_PARSE_INT"]
["sanitizer-id","JAXRS_SANITIZER_PARSE_LONG"]
["sanitizer-id","JAXRS_SANITIZER_UUID"]
["sanitizer-id","SANITIZER_1"]
["sanitizer-id","SANITIZER_2"]
["sanitizer-id","SANITIZER_3"]
["sanitizer-id","SANITIZER_4"]
["sanitizer-id","SANITIZER_5"]
["sanitizer-id","SANITIZER_6"]
["sanitizer-id","ext.java.esapi-html"]
["sanitizer-id","ext.java.html"]
["sanitizer-id","ext.java.integer"]
["sanitizer-id","ext.js.basename"]
["sanitizer-id","ext.js.dompurify"]
["sanitizer-id","ext.js.html"]
["sanitizer-id","ext.js.uri-component"]
["sanitizer-id","ext.php.basename"]
["sanitizer-id","ext.php.html"]
["sanitizer-id","ext.php.integer"]
["sanitizer-id","ext.php.shell-arg"]
["sanitizer-id","ext10.java.commons-xml10"]
["sanitizer-id","ext10.java.commons-xml11"]
["sanitizer-id","ext10.java.esapi-xml-attribute"]
["sanitizer-id","ext10.java.esapi-xml-text"]
["sanitizer-id","ext10.java.owasp-xml-attribute"]
["sanitizer-id","ext10.java.owasp-xml-text"]
["sanitizer-id","ext10.python.bs4-html-text"]
["sanitizer-id","ext10.python.bs4-xml-text"]
["sanitizer-id","ext10.python.glob-literal"]
["sanitizer-id","ext10.python.mako-entities"]
["sanitizer-id","ext10.python.mako-xml-text"]
["sanitizer-id","ext10.python.nh3-text"]
["sanitizer-id","ext11.cloud.entities-text"]
["sanitizer-id","ext11.cloud.html-attribute"]
["sanitizer-id","ext11.cloud.low-controls"]
["sanitizer-id","ext11.cloud.url-component"]
["sanitizer-id","ext11.cloud.url-query"]
["sanitizer-id","ext11.cloud.vt-controls"]
["sanitizer-id","ext11.framework.mysql-identifier"]
["sanitizer-id","ext11.framework.nunjucks-text"]
["sanitizer-id","ext11.framework.pg-identifier"]
["sanitizer-id","ext11.framework.pg-literal"]
["sanitizer-id","ext11.framework.sql-integer"]
["sanitizer-id","ext11.framework.xss-text"]
["sanitizer-id","ext12.go.html-policy"]
["sanitizer-id","ext12.go.shell-argv"]
["sanitizer-id","ext12.go.shell-word"]
["sanitizer-id","ext12.go.sql-identifier"]
["sanitizer-id","ext12.go.sql-literal"]
["sanitizer-id","ext12.go.url-query-component"]
["sanitizer-id","ext12.php.base64-text"]
["sanitizer-id","ext12.php.dbal-identifier"]
["sanitizer-id","ext12.php.json-js-value"]
["sanitizer-id","ext12.php.mysqli-literal"]
["sanitizer-id","ext12.php.pg-identifier"]
["sanitizer-id","ext12.php.sqlite-literal"]
["sanitizer-id","ext13.java.esapi-js"]
["sanitizer-id","ext13.java.esapi-ldap"]
["sanitizer-id","ext13.java.owasp-js"]
["sanitizer-id","ext13.java.owasp-js-attribute"]
["sanitizer-id","ext13.java.owasp-js-block"]
["sanitizer-id","ext13.java.spring-ldap-name"]
["sanitizer-id","ext13.python.django-filter-html"]
["sanitizer-id","ext13.python.django-js-string"]
["sanitizer-id","ext13.python.ldap-filter"]
["sanitizer-id","ext13.python.ldap-rdn"]
["sanitizer-id","ext13.python.mistune-entity"]
["sanitizer-id","ext13.python.mistune-html"]
["sanitizer-id","ext2.java.header"]
["sanitizer-id","ext2.java.html"]
["sanitizer-id","ext2.java.regex"]
["sanitizer-id","ext2.js.he"]
["sanitizer-id","ext2.js.html"]
["sanitizer-id","ext2.js.regex"]
["sanitizer-id","ext2.php.html"]
["sanitizer-id","ext2.php.laminas-html"]
["sanitizer-id","ext2.python.html"]
["sanitizer-id","ext2.python.markupsafe"]
["sanitizer-id","ext2.python.regex"]
["sanitizer-id","ext2.python.shell-arg"]
["sanitizer-id","ext3.go.html"]
["sanitizer-id","ext3.go.regex"]
["sanitizer-id","ext3.go.template-html"]
["sanitizer-id","ext3.java.html-content"]
["sanitizer-id","ext3.java.html4"]
["sanitizer-id","ext3.java.ldap"]
["sanitizer-id","ext3.js.entities"]
["sanitizer-id","ext3.js.sanitize-html"]
["sanitizer-id","ext3.js.xss"]
["sanitizer-id","ext3.python.bleach"]
["sanitizer-id","ext3.python.html"]
["sanitizer-id","ext3.python.xml-text"]
["sanitizer-id","ext4.go.ascii-literal"]
["sanitizer-id","ext4.go.html-text"]
["sanitizer-id","ext4.go.quoted-literal"]
["sanitizer-id","ext4.java.esapi-attribute"]
["sanitizer-id","ext4.java.html-attribute"]
["sanitizer-id","ext4.java.unquoted-attribute"]
["sanitizer-id","ext4.php.attribute"]
["sanitizer-id","ext4.php.html"]
["sanitizer-id","ext4.php.textarea"]
["sanitizer-id","ext4.python.conditional-html"]
["sanitizer-id","ext4.python.nh3"]
["sanitizer-id","ext4.python.xhtml"]
["sanitizer-id","ext5.go.ascii-rune-literal"]
["sanitizer-id","ext5.go.rune-literal"]
["sanitizer-id","ext5.go.string-literal"]
["sanitizer-id","ext5.java.decimal-html"]
["sanitizer-id","ext5.java.hex-html"]
["sanitizer-id","ext5.java.html5"]
["sanitizer-id","ext5.js.he-escape"]
["sanitizer-id","ext5.js.html-entities"]
["sanitizer-id","ext5.js.xml-entities"]
["sanitizer-id","ext5.python.json-script"]
["sanitizer-id","ext5.python.markup-escape"]
["sanitizer-id","ext5.python.quoted-attribute"]
["sanitizer-id","ext6.go.int64-decimal"]
["sanitizer-id","ext6.go.integer-decimal"]
["sanitizer-id","ext6.go.js-string"]
["sanitizer-id","ext6.go.js-variadic-string"]
["sanitizer-id","ext6.go.path-component"]
["sanitizer-id","ext6.go.query-component"]
["sanitizer-id","ext6.php.data-html"]
["sanitizer-id","ext6.php.integer-literal"]
["sanitizer-id","ext6.php.js-string"]
["sanitizer-id","ext6.php.ldap-default-escape"]
["sanitizer-id","ext6.php.post-html"]
["sanitizer-id","ext6.php.xml-text"]
["sanitizer-id","ext7.java.commons-html3"]
["sanitizer-id","ext7.java.html4-xmlstyle"]
["sanitizer-id","ext7.java.html5-xmlstyle"]
["sanitizer-id","ext7.java.jsoup-html"]
["sanitizer-id","ext7.java.regex-replacement"]
["sanitizer-id","ext7.java.wicket-markup"]
["sanitizer-id","ext7.python.bottle-html"]
["sanitizer-id","ext7.python.django-forceescape"]
["sanitizer-id","ext7.python.jinja-forceescape"]
["sanitizer-id","ext7.python.mako-html"]
["sanitizer-id","ext7.python.markup-silent"]
["sanitizer-id","ext7.python.regex-literal"]
["sanitizer-id","ext8.node.bun-html"]
["sanitizer-id","ext8.node.html-entities"]
["sanitizer-id","ext8.node.html-escaper"]
["sanitizer-id","ext8.node.lodash-html"]
["sanitizer-id","ext8.node.posix-basename"]
["sanitizer-id","ext8.node.win32-basename"]
["sanitizer-id","ext8.web.entities-utf8"]
["sanitizer-id","ext8.web.handlebars-html"]
["sanitizer-id","ext8.web.mongoose-filter"]
["sanitizer-id","ext8.web.mustache-html"]
["sanitizer-id","ext8.web.sequelize-literal"]
["sanitizer-id","ext8.web.sqlstring-literal"]
["sanitizer-id","ext9.go.boolean-literal"]
["sanitizer-id","ext9.go.float-text"]
["sanitizer-id","ext9.go.hex-text"]
["sanitizer-id","ext9.go.ldap-dn"]
["sanitizer-id","ext9.go.ldap-filter"]
["sanitizer-id","ext9.go.unsigned-decimal"]
["sanitizer-id","ext9.php.cake-html"]
["sanitizer-id","ext9.php.ci-html"]
["sanitizer-id","ext9.php.hex-bytes"]
["sanitizer-id","ext9.php.hex-integer"]
["sanitizer-id","ext9.php.html-attribute"]
["sanitizer-id","ext9.php.js-string"]
["sanitizer-id","hono-parse-int"]
["sanitizer-id","java.filename.getName"]
["sanitizer-id","java.integer.parseInt"]
["sanitizer-id","js.DOMPurify.sanitize"]
["sanitizer-id","js.integer.parseInt"]
["sanitizer-id","js.path.basename"]
["sanitizer-id","nextjs.Number"]
["sanitizer-id","nextjs.basename"]
["sanitizer-id","nextjs.encodeURIComponent"]
["sanitizer-id","nextjs.parseInt"]
["sanitizer-id","thinkphp.addslashes"]
["sanitizer-id","thinkphp.basename"]
["sanitizer-id","thinkphp.escapeshellarg"]
["sanitizer-id","thinkphp.floatval"]
["sanitizer-id","thinkphp.htmlspecialchars"]
["sanitizer-id","thinkphp.intval"]
["sink","$().html"]
["sink","*.$where"]
["sink","*.aggregate"]
["sink","*.countDocuments"]
["sink","*.createContextualFragment"]
["sink","*.deleteMany"]
["sink","*.deleteOne"]
["sink","*.distinct"]
["sink","*.find"]
["sink","*.findOne"]
["sink","*.findOneAndDelete"]
["sink","*.findOneAndReplace"]
["sink","*.findOneAndUpdate"]
["sink","*.insertAdjacentHTML"]
["sink","*.objects.raw"]
["sink","*.updateMany"]
["sink","*.updateOne"]
["sink","@alipay/egg-slark.default.generate"]
["sink","@alipay/egg-slark.generate"]
["sink","Access"]
["sink","Add"]
["sink","Aggregate"]
["sink","Alias"]
["sink","And"]
["sink","AsciiJSON"]
["sink","Astro.redirect"]
["sink","Begin.Exec"]
["sink","Begin.ExecContext"]
["sink","Begin.Query"]
["sink","BeginTx.Exec"]
["sink","BeginTx.ExecContext"]
["sink","BeginTx.Query"]
["sink","Blade.render"]
["sink","Chdir"]
["sink","Chmod"]
["sink","Chown"]
["sink","Chromium"]
["sink","Chroot"]
["sink","Chtimes"]
["sink","ColumnExpr"]
["sink","CombinedOutput"]
["sink","Command"]
["sink","CommandContext"]
["sink","Compile"]
["sink","CountDocuments"]
["sink","Create"]
["sink","CreateHeader"]
["sink","CreateTemp"]
["sink","DB.raw"]
["sink","DB.select"]
["sink","Data"]
["sink","Db.execute"]
["sink","Db.query"]
["sink","Decode"]
["sink","DeleteMany"]
["sink","DeleteOne"]
["sink","Dial"]
["sink","DialContext"]
["sink","DialTimeout"]
["sink","Distinct"]
["sink","DistinctOn"]
["sink","Do"]
["sink","DoCommit"]
["sink","DoExec"]
["sink","DoPrepare"]
["sink","DoQuery"]
["sink","Document.parseHTMLUnsafe"]
["sink","Error"]
["sink","EvalSymlinks"]
["sink","Exec"]
["sink","ExecContext"]
["sink","ExecOne"]
["sink","ExecOneContext"]
["sink","Execute"]
["sink","ExecuteTemplate"]
["sink","File"]
["sink","FileAttachment"]
["sink","FileFS"]
["sink","FileFromFS"]
["sink","FileInputStream"]
["sink","FileOutputStream"]
["sink","FileReader"]
["sink","FileSystemResource"]
["sink","FileWriter"]
["sink","Find"]
["sink","FindInBatches"]
["sink","FindOne"]
["sink","FindOneAndDelete"]
["sink","FindOneAndReplace"]
["sink","FindOneAndUpdate"]
["sink","First"]
["sink","Flask.send_from_directory"]
["sink","For"]
["sink","ForkExec"]
["sink","FormatQuery"]
["sink","Fprint"]
["sink","Fprintf"]
["sink","Function"]
["sink","GCMParameterSpec"]
["sink","Get"]
["sink","GetAll"]
["sink","GetArray"]
["sink","GetContext"]
["sink","GetCount"]
["sink","GetOne"]
["sink","GetScan"]
["sink","GetStruct"]
["sink","GetStructs"]
["sink","GetValue"]
["sink","Glob"]
["sink","Group"]
["sink","GroupBy"]
["sink","GroupExpr"]
["sink","HTML"]
["sink","HTMLAttr"]
["sink","HTMLBlob"]
["sink","Handlebars.SafeString"]
["sink","Handlebars.precompile"]
["sink","Having"]
["sink","HttpGet"]
["sink","HttpPost"]
["sink","HttpUriRequestBase"]
["sink","In"]
["sink","Infof"]
["sink","InsecureSkipVerify"]
["sink","IvParameterSpec"]
["sink","JS"]
["sink","JSON"]
["sink","JSON.stringify"]
["sink","JSONP"]
["sink","Join"]
["sink","Joins"]
["sink","Last"]
["sink","Lchown"]
["sink","Link"]
["sink","Listen"]
["sink","ListenPacket"]
["sink","LoadHTMLFiles"]
["sink","LoadHTMLGlob"]
["sink","LookPath"]
["sink","LookupHost"]
["sink","Lstat"]
["sink","MatchString"]
["sink","Mkdir"]
["sink","MkdirAll"]
["sink","MkdirTemp"]
["sink","Mkfifo"]
["sink","Mknod"]
["sink","Model.where"]
["sink","ModelAndView"]
["sink","ModelTableExpr"]
["sink","Msgf"]
["sink","MustCompile"]
["sink","MustExec"]
["sink","MustExecContext"]
["sink","Mustache.render"]
["sink","MyModel.objects.raw"]
["sink","MyModel.raw"]
["sink","NamedExec"]
["sink","NamedExecContext"]
["sink","NamedQuery"]
["sink","NamedQueryContext"]
["sink","NewAddRequest"]
["sink","NewFileTransport"]
["sink","NewModifyRequest"]
["sink","NewRaw"]
["sink","NewRequestWithContext"]
["sink","NextResponse.redirect"]
["sink","NextResponse.rewrite"]
["sink","Not"]
["sink","NotIn"]
["sink","Open"]
["sink","OpenFile"]
["sink","OpenInRoot"]
["sink","OpenReader"]
["sink","OpenRoot"]
["sink","Or"]
["sink","Order"]
["sink","OrderBy"]
["sink","OrderExpr"]
["sink","Output"]
["sink","PBEKeySpec"]
["sink","PBEParameterSpec"]
["sink","Parse"]
["sink","ParseExpr"]
["sink","ParseExprFrom"]
["sink","ParseFS"]
["sink","ParseFiles"]
["sink","ParseGlob"]
["sink","Pluck"]
["sink","Post"]
["sink","PostForm"]
["sink","Prepare"]
["sink","PrepareContext"]
["sink","Printf"]
["sink","Prisma.raw"]
["sink","ProcessBuilder"]
["sink","PureJSON"]
["sink","Query"]
["sink","QueryContext"]
["sink","QueryInterface"]
["sink","QueryOne"]
["sink","QueryOneContext"]
["sink","QueryRow"]
["sink","QueryRowContext"]
["sink","QueryRowxContext"]
["sink","QueryString"]
["sink","Queryx"]
["sink","QueryxContext"]
["sink","Random"]
["sink","RandomAccessFile"]
["sink","Raw"]
["sink","ReadDir"]
["sink","ReadFile"]
["sink","Readlink"]
["sink","Redirect"]
["sink","RedirectView"]
["sink","Remove"]
["sink","RemoveAll"]
["sink","Rename"]
["sink","Render"]
["sink","ReplaceOne"]
["sink","ResolveIPAddr"]
["sink","ResolveTCPAddr"]
["sink","ResolveUDPAddr"]
["sink","Rmdir"]
["sink","Run"]
["sink","RunScript"]
["sink","RunString"]
["sink","Runtime.getRuntime().exec"]
["sink","S().Infof"]
["sink","SQL"]
["sink","SearchWithPaging"]
["sink","SecretKeySpec"]
["sink","Select"]
["sink","SelectContext"]
["sink","SendFile"]
["sink","SendHeader"]
["sink","ServeFile"]
["sink","ServeFileFS"]
["sink","Set"]
["sink","SetExpr"]
["sink","SetHeader"]
["sink","SimpleXMLElement"]
["sink","SinkUtil.sink"]
["sink","Socket"]
["sink","Sql"]
["sink","StartProcess"]
["sink","Stat"]
["sink","Statement.AddClause"]
["sink","Statement.AddClauseIfNotExists"]
["sink","String"]
["sink","Sum"]
["sink","SumInt"]
["sink","Sums"]
["sink","SumsInt"]
["sink","Symfony\\Component\\Process\\Process"]
["sink","Symfony\\Component\\Process\\Process::fromShellCommandline"]
["sink","Symlink"]
["sink","Table"]
["sink","TableExpr"]
["sink","Take"]
["sink","Template"]
["sink","Template.render"]
["sink","Truncate"]
["sink","URL"]
["sink","Unlink"]
["sink","Unmarshal"]
["sink","UpdateMany"]
["sink","UpdateOne"]
["sink","UrlResource"]
["sink","User.aggregate"]
["sink","User.find"]
["sink","User.query().whereRaw"]
["sink","View.display"]
["sink","Walk"]
["sink","WalkDir"]
["sink","Watch"]
["sink","WebSocket"]
["sink","Where"]
["sink","WhereIn"]
["sink","WhereInMulti"]
["sink","WhereOr"]
["sink","Write"]
["sink","WriteFile"]
["sink","WriteHeader"]
["sink","WriteString"]
["sink","XML"]
["sink","YAML"]
["sink","YAML.stringify"]
["sink","[innerHTML]"]
["sink","_.defaultsDeep"]
["sink","_.merge"]
["sink","_.mergeWith"]
["sink","_.set"]
["sink","_.template"]
["sink","__construct"]
["sink","__taint_sink"]
["sink","add"]
["sink","addAllowedOrigin"]
["sink","addArgument"]
["sink","addBatch"]
["sink","addCookie"]
["sink","addFile"]
["sink","addFromString"]
["sink","addHeader"]
["sink","agent.streamChat"]
["sink","aiofiles.open"]
["sink","aiohttp.ClientSession.get"]
["sink","aiohttp.request"]
["sink","app.curl"]
["sink","append"]
["sink","appendBody"]
["sink","appendScript"]
["sink","assert"]
["sink","asyncio.create_subprocess_shell"]
["sink","authenticate"]
["sink","axios"]
["sink","axios.delete"]
["sink","axios.get"]
["sink","axios.post"]
["sink","axios.put"]
["sink","axios.request"]
["sink","batchUpdate"]
["sink","blobServiceClient.getContainerClient"]
["sink","body"]
["sink","booleanTemplate"]
["sink","bottle.HTTPResponse"]
["sink","build"]
["sink","buildFromDirectory"]
["sink","call_user_func"]
["sink","call_user_func_array"]
["sink","chameleon.PageTemplate"]
["sink","checkServerTrusted"]
["sink","child_process.exec"]
["sink","child_process.execFile"]
["sink","child_process.execFileSync"]
["sink","child_process.execSync"]
["sink","child_process.fork"]
["sink","child_process.spawn"]
["sink","child_process.spawnSync"]
["sink","chmod"]
["sink","chown"]
["sink","chroot"]
["sink","clickhouse.query"]
["sink","cluster.setupPrimary"]
["sink","collection.aggregate"]
["sink","collection.find"]
["sink","command"]
["sink","compile"]
["sink","compileExpression"]
["sink","compileFunction"]
["sink","compileString"]
["sink","conn.Query"]
["sink","conn.QueryOne"]
["sink","conn.Queue"]
["sink","conn.QueueOne"]
["sink","conn.Write"]
["sink","conn.WriteOne"]
["sink","conn.query"]
["sink","connection.execute"]
["sink","connection.local"]
["sink","connection.query"]
["sink","connection.run"]
["sink","console.error"]
["sink","console.log"]
["sink","console.warn"]
["sink","copy"]
["sink","copyInputStreamToFile"]
["sink","create"]
["sink","createDirectories"]
["sink","createDirectory"]
["sink","createExpression"]
["sink","createLink"]
["sink","createMutationQuery"]
["sink","createNativeQuery"]
["sink","createQuery"]
["sink","createSQLQuery"]
["sink","createScript"]
["sink","createSelectionQuery"]
["sink","createSymbolicLink"]
["sink","createTemplate"]
["sink","createUpdate"]
["sink","createValueExpression"]
["sink","createXMLEventReader"]
["sink","createXMLStreamReader"]
["sink","create_function"]
["sink","crypto.createCipher"]
["sink","crypto.createHash"]
["sink","ctx.app.mysql.query"]
["sink","ctx.curl"]
["sink","ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]
["sink","ctx.oneapi.chairmosn.EchoFacade.echo"]
["sink","ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]
["sink","ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","ctx.redirect"]
["sink","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]
["sink","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]
["sink","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]
["sink","curl_exec"]
["sink","curl_init"]
["sink","curl_setopt"]
["sink","cursor.execute"]
["sink","cursor.executemany"]
["sink","dangerouslySetInnerHTML"]
["sink","dataSource.query"]
["sink","db.execute_sql"]
["sink","db.query"]
["sink","db2_exec"]
["sink","deepmerge"]
["sink","delete"]
["sink","deleteIfExists"]
["sink","display"]
["sink","django.db.models.expressions.RawSQL"]
["sink","django.http.HttpResponse"]
["sink","django.http.HttpResponseRedirect"]
["sink","django.settings.SECRET_KEY"]
["sink","django.shortcuts.redirect"]
["sink","django.shortcuts.render"]
["sink","django.utils.safestring.mark_safe"]
["sink","dns.lookup"]
["sink","dns.resolve4"]
["sink","dns_get_record"]
["sink","doT.template"]
["sink","document.write"]
["sink","document.writeln"]
["sink","dom-iterator.next"]
["sink","domParser.parseFromString"]
["sink","drizzle.sql.raw"]
["sink","duckdb.sql"]
["sink","echo"]
["sink","ejs.compile"]
["sink","ejs.render"]
["sink","elastic.search"]
["sink","electron.shell.openExternal"]
["sink","element.insertAdjacentHTML"]
["sink","element.setHTMLUnsafe"]
["sink","engine.execute"]
["sink","environment.compile_expression"]
["sink","error_log"]
["sink","eta.renderString"]
["sink","eval"]
["sink","evalToBoolean"]
["sink","evalToString"]
["sink","evaluate"]
["sink","evaluateString"]
["sink","exchange"]
["sink","exec"]
["sink","exec.Command"]
["sink","exec.CommandContext"]
["sink","exec.LookPath"]
["sink","execFile"]
["sink","execFileSync"]
["sink","execForLines"]
["sink","execForStr"]
["sink","execSync"]
["sink","execa"]
["sink","execaCommand"]
["sink","execaSync"]
["sink","execute"]
["sink","executeCommand"]
["sink","executeExpression"]
["sink","executeLargeUpdate"]
["sink","executeQuery"]
["sink","executeStatement"]
["sink","executeUpdate"]
["sink","exif_read_data"]
["sink","expand"]
["sink","express.static"]
["sink","extend"]
["sink","extractTo"]
["sink","fastapi.Response"]
["sink","fastapi.responses.FileResponse"]
["sink","fastapi.responses.HTMLResponse"]
["sink","fastapi.responses.RedirectResponse"]
["sink","fetch"]
["sink","fetchAllAssociative"]
["sink","fetchFirstColumn"]
["sink","fetchOne"]
["sink","fetchValue"]
["sink","fieldRaw"]
["sink","file"]
["sink","file_exists"]
["sink","file_get_contents"]
["sink","file_put_contents"]
["sink","filemtime"]
["sink","fileperms"]
["sink","filesize"]
["sink","filetype"]
["sink","flask.Response"]
["sink","flask.make_response"]
["sink","flask.redirect"]
["sink","flask.render_template"]
["sink","flask.render_template_string"]
["sink","flask.send_file"]
["sink","flask.send_from_directory"]
["sink","fopen"]
["sink","forName"]
["sink","format"]
["sink","fputcsv"]
["sink","frame.query"]
["sink","fromRaw"]
["sink","fromShellCommandline"]
["sink","fromXML"]
["sink","fs.createReadStream"]
["sink","fs.createWriteStream"]
["sink","fs.open"]
["sink","fs.opendir"]
["sink","fs.promises.access"]
["sink","fs.promises.copyFile"]
["sink","fs.promises.mkdir"]
["sink","fs.promises.readFile"]
["sink","fs.promises.rename"]
["sink","fs.promises.rm"]
["sink","fs.promises.unlink"]
["sink","fs.promises.writeFile"]
["sink","fs.readFile"]
["sink","fs.readFileSync"]
["sink","fs.readdir"]
["sink","fs.rm"]
["sink","fs.rmSync"]
["sink","fs.stat"]
["sink","fs.unlink"]
["sink","fs.unlinkSync"]
["sink","fs.watch"]
["sink","fs.writeFile"]
["sink","fs.writeFileSync"]
["sink","fs/promises.readFile"]
["sink","fsockopen"]
["sink","fsspec.open"]
["sink","fwrite"]
["sink","get"]
["sink","getAttributes"]
["sink","getForEntity"]
["sink","getForObject"]
["sink","getInstance"]
["sink","getLiteralTemplate"]
["sink","getTemplate"]
["sink","getValue"]
["sink","get_headers"]
["sink","get_results"]
["sink","get_var"]
["sink","getimagesize"]
["sink","glob"]
["sink","glob.glob"]
["sink","globalThis.RegExp"]
["sink","globalThis.fetch"]
["sink","got"]
["sink","got.get"]
["sink","got.post"]
["sink","groupByRaw"]
["sink","grpc.Client"]
["sink","gzopen"]
["sink","h.response"]
["sink","h3.send"]
["sink","handlebars.compile"]
["sink","having"]
["sink","havingRaw"]
["sink","header"]
["sink","header_remove"]
["sink","highlight_file"]
["sink","hono.Context.html"]
["sink","hono.Context.redirect"]
["sink","html"]
["sink","http.Get"]
["sink","http.Head"]
["sink","http.NewRequest"]
["sink","http.NewRequestWithContext"]
["sink","http.Post"]
["sink","http.PostForm"]
["sink","http.client.HTTPConnection.request"]
["sink","http.get"]
["sink","http.request"]
["sink","http2.connect"]
["sink","http2stream.end"]
["sink","http_response_code"]
["sink","https.Agent"]
["sink","https.get"]
["sink","https.request"]
["sink","httpx.AsyncClient.get"]
["sink","httpx.delete"]
["sink","httpx.get"]
["sink","httpx.patch"]
["sink","httpx.post"]
["sink","httpx.put"]
["sink","httpx.request"]
["sink","igbinary_unserialize"]
["sink","importStylesheet"]
["sink","importlib.import_module"]
["sink","importlib.machinery.SourceFileLoader"]
["sink","importlib.util.spec_from_file_location"]
["sink","include"]
["sink","include_once"]
["sink","inlineTemplate"]
["sink","inspector.open"]
["sink","invoke"]
["sink","invokeFunction"]
["sink","io.open"]
["sink","io.to"]
["sink","ioredis.call"]
["sink","ioredis.defineCommand"]
["sink","ioutil.ReadFile"]
["sink","ioutil.WriteFile"]
["sink","is_dir"]
["sink","is_file"]
["sink","is_readable"]
["sink","jQuery().html"]
["sink","jQuery.html"]
["sink","java.io.File"]
["sink","java.io.FileInputStream"]
["sink","java.net.URL"]
["sink","jinja2.Environment.from_string"]
["sink","jinja2.Template"]
["sink","jose.decodeJwt"]
["sink","jose.jwtVerify"]
["sink","js-yaml.load"]
["sink","js2py.eval_js"]
["sink","json.xxdumps"]
["sink","jsonwebtoken.decode"]
["sink","jsonwebtoken.verify"]
["sink","knex.havingRaw"]
["sink","knex.orderByRaw"]
["sink","knex.raw"]
["sink","knex.schema.raw"]
["sink","knex.whereRaw"]
["sink","langchain_core.prompts.PromptTemplate.from_template"]
["sink","ldap.search"]
["sink","ldap.search_ext_s"]
["sink","ldap.search_s"]
["sink","ldap3.Connection.search"]
["sink","ldap_add"]
["sink","ldap_connection.modify_dn"]
["sink","ldap_connection.search"]
["sink","ldap_list"]
["sink","ldap_modify"]
["sink","ldap_read"]
["sink","ldap_search"]
["sink","liquid.parseAndRender"]
["sink","load"]
["sink","loadAll"]
["sink","loadAs"]
["sink","loadClass"]
["sink","loadHTML"]
["sink","loadHTMLFile"]
["sink","loadLibrary"]
["sink","loadXML"]
["sink","location"]
["sink","lodash.defaultsDeep"]
["sink","lodash.merge"]
["sink","lodash.mergeWith"]
["sink","lodash.set"]
["sink","lodash.template"]
["sink","logging.Logger.error"]
["sink","logging.Logger.info"]
["sink","logging.exception"]
["sink","lookup"]
["sink","lookup.get_template"]
["sink","lookupContext"]
["sink","lookupLink"]
["sink","lstat"]
["sink","lxml.etree.XML"]
["sink","lxml.etree.XPath"]
["sink","lxml.etree.XSLT"]
["sink","lxml.etree._Element.xpath"]
["sink","lxml.etree.fromstring"]
["sink","lxml.etree.parse"]
["sink","mail"]
["sink","mako.template.Template"]
["sink","marshal.loads"]
["sink","md5Hex"]
["sink","md5_file"]
["sink","me"]
["sink","mergeTemplate"]
["sink","mikroConnection.execute"]
["sink","mkdir"]
["sink","motor_collection.find_one"]
["sink","move"]
["sink","move_uploaded_file"]
["sink","msgpack.encode"]
["sink","mssql.Request.batch"]
["sink","multi_query"]
["sink","mysql2.createConnection.query"]
["sink","mysql_cursor.executemany"]
["sink","mysql_query"]
["sink","mysqli_execute_query"]
["sink","mysqli_multi_query"]
["sink","mysqli_prepare"]
["sink","mysqli_query"]
["sink","mysqli_real_query"]
["sink","nativeSQL"]
["sink","navigateTo"]
["sink","net.connect"]
["sink","net.createConnection"]
["sink","newBufferedReader"]
["sink","newBufferedWriter"]
["sink","newBuilder"]
["sink","newByteChannel"]
["sink","newInputStream"]
["sink","newInstance"]
["sink","newOutputStream"]
["sink","newSchema"]
["sink","newTemplates"]
["sink","newTransformer"]
["sink","next/navigation.redirect"]
["sink","next/server.NextResponse.redirect"]
["sink","node-fetch"]
["sink","node-serialize.unserialize"]
["sink","node:vm.runInContext"]
["sink","node:vm.runInNewContext"]
["sink","node:vm.runInThisContext"]
["sink","node:vm2.VM.run"]
["sink","nunjucks.compile"]
["sink","nunjucks.renderString"]
["sink","odbc_exec"]
["sink","open"]
["sink","openConnection"]
["sink","openStream"]
["sink","opendir"]
["sink","orderByRaw"]
["sink","orderRaw"]
["sink","org.springframework.web.servlet.ModelAndView"]
["sink","org.springframework.web.servlet.view.RedirectView"]
["sink","os.Create"]
["sink","os.Open"]
["sink","os.OpenFile"]
["sink","os.ReadFile"]
["sink","os.Remove"]
["sink","os.RemoveAll"]
["sink","os.WriteFile"]
["sink","os.execl"]
["sink","os.execle"]
["sink","os.execlp"]
["sink","os.execlpe"]
["sink","os.execv"]
["sink","os.execve"]
["sink","os.execvp"]
["sink","os.execvpe"]
["sink","os.popen"]
["sink","os.posix_spawn"]
["sink","os.posix_spawnp"]
["sink","os.remove"]
["sink","os.rename"]
["sink","os.rmdir"]
["sink","os.spawnv"]
["sink","os.spawnvp"]
["sink","os.system"]
["sink","os.unlink"]
["sink","page.evaluate"]
["sink","page.goto"]
["sink","page.setContent"]
["sink","pandas.read_sql_query"]
["sink","parse"]
["sink","parseClass"]
["sink","parseExpression"]
["sink","parseObject"]
["sink","parseText"]
["sink","parse_ini_file"]
["sink","passthru"]
["sink","pathlib.Path.open"]
["sink","pathlib.Path.read_bytes"]
["sink","pathlib.Path.read_text"]
["sink","pathlib.Path.write_bytes"]
["sink","pathlib.Path.write_text"]
["sink","pcntl_exec"]
["sink","pfsockopen"]
["sink","pg.fetch"]
["sink","pg.fetchrow"]
["sink","pg_prepare"]
["sink","pg_query"]
["sink","pg_query_params"]
["sink","pg_send_query"]
["sink","pg_send_query_params"]
["sink","pickle.dump"]
["sink","pickle.dumps"]
["sink","pickle.load"]
["sink","pickle.loads"]
["sink","pino.info"]
["sink","polars.read_database"]
["sink","pool.query"]
["sink","popen"]
["sink","post"]
["sink","postForObject"]
["sink","postgresClient.unsafe"]
["sink","preg_replace"]
["sink","prepare"]
["sink","prepareCall"]
["sink","prepareStatement"]
["sink","print"]
["sink","print_r"]
["sink","printf"]
["sink","println"]
["sink","prisma.$executeRawUnsafe"]
["sink","prisma.$queryRawUnsafe"]
["sink","proc_open"]
["sink","process"]
["sink","proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","psycopg.sql.SQL"]
["sink","pug.compile"]
["sink","pug.render"]
["sink","pug.renderFile"]
["sink","putArchiveEntry"]
["sink","putTemplate"]
["sink","pyramid.response.Response"]
["sink","query"]
["sink","queryColumn"]
["sink","queryForList"]
["sink","queryForObject"]
["sink","queryForRowSet"]
["sink","querySingle"]
["sink","queryValue"]
["sink","random"]
["sink","range.createContextualFragment"]
["sink","rawCommand"]
["sink","re.compile"]
["sink","read"]
["sink","readAllBytes"]
["sink","readAllLines"]
["sink","readAttributes"]
["sink","readClassAndObject"]
["sink","readObject"]
["sink","readObjectOrNull"]
["sink","readString"]
["sink","readSymbolicLink"]
["sink","readUnshared"]
["sink","readValue"]
["sink","readfile"]
["sink","readgzfile"]
["sink","readlink"]
["sink","real_query"]
["sink","redirect"]
["sink","redis.eval"]
["sink","redis.sendCommand"]
["sink","regex.compile"]
["sink","regex.fullmatch"]
["sink","remix.redirect"]
["sink","rename"]
["sink","render"]
["sink","renderToString"]
["sink","replaceFirst"]
["sink","reply.redirect"]
["sink","reply.send"]
["sink","repository.query"]
["sink","request"]
["sink","request.urlopen"]
["sink","requestAsync"]
["sink","requests.get"]
["sink","requests.head"]
["sink","requests.post"]
["sink","requests.request"]
["sink","require"]
["sink","require_once"]
["sink","res.download"]
["sink","res.end"]
["sink","res.header"]
["sink","res.json"]
["sink","res.location"]
["sink","res.redirect"]
["sink","res.send"]
["sink","res.sendFile"]
["sink","res.setHeader"]
["sink","res.status().send"]
["sink","res.write"]
["sink","response.end"]
["sink","response.send"]
["sink","response.write"]
["sink","resultQuery"]
["sink","rimraf"]
["sink","rmdir"]
["sink","rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","run"]
["sink","s3.GetObjectCommand"]
["sink","s3.PutObjectCommand"]
["sink","s3.download_file"]
["sink","s3.upload_file"]
["sink","sanic.response.html"]
["sink","scandir"]
["sink","search"]
["sink","searchForObject"]
["sink","secret.compare"]
["sink","seeOther"]
["sink","select"]
["sink","selectRaw"]
["sink","send"]
["sink","sendRedirect"]
["sink","sequelize.literal"]
["sink","sequelize.query"]
["sink","session.execute"]
["sink","set"]
["sink","setAllowCredentials"]
["sink","setAttribute"]
["sink","setContent"]
["sink","setDataSourceName"]
["sink","setHeader"]
["sink","setLocation"]
["sink","setPosixFilePermissions"]
["sink","setScript"]
["sink","setSql"]
["sink","setUrl"]
["sink","setValue"]
["sink","setcookie"]
["sink","setrawcookie"]
["sink","sha1Hex"]
["sink","sha1_file"]
["sink","shadowRoot.setHTMLUnsafe"]
["sink","shell_exec"]
["sink","shelljs.exec"]
["sink","shelve.open"]
["sink","shutil.chown"]
["sink","shutil.copy"]
["sink","shutil.copy2"]
["sink","shutil.copyfile"]
["sink","shutil.copytree"]
["sink","shutil.move"]
["sink","shutil.rmtree"]
["sink","shutil.unpack_archive"]
["sink","simpleQuery"]
["sink","simplexml_load_file"]
["sink","simplexml_load_string"]
["sink","smart_open.open"]
["sink","smtplib.SMTP.sendmail"]
["sink","socket_bind"]
["sink","socket_connect"]
["sink","spawn"]
["sink","spawnSync"]
["sink","sqlQuery"]
["sink","sqlUpdate"]
["sink","sqlalchemy.literal_column"]
["sink","sqlalchemy.text"]
["sink","sqlite3.connect"]
["sink","squirrel.Delete"]
["sink","squirrel.Expr"]
["sink","squirrel.Insert"]
["sink","squirrel.Select"]
["sink","squirrel.Update"]
["sink","ssh.exec_command"]
["sink","ssh2-sftp-client.get"]
["sink","ssh2-sftp-client.put"]
["sink","ssh2_exec"]
["sink","starlette.responses.FileResponse"]
["sink","starlette.responses.HTMLResponse"]
["sink","starlette.responses.RedirectResponse"]
["sink","stat"]
["sink","statement"]
["sink","storage.bucket"]
["sink","stream_socket_client"]
["sink","stream_socket_server"]
["sink","stringTemplate"]
["sink","structlog.get_logger().msg"]
["sink","subprocess.Popen"]
["sink","subprocess.call"]
["sink","subprocess.check_call"]
["sink","subprocess.check_output"]
["sink","subprocess.getoutput"]
["sink","subprocess.getstatusoutput"]
["sink","subprocess.run"]
["sink","superagent.get"]
["sink","superagent.post"]
["sink","symlink"]
["sink","syscall.Exec"]
["sink","syscall.ForkExec"]
["sink","syslog"]
["sink","system"]
["sink","tar.extract"]
["sink","tarfile.TarFile.extract"]
["sink","tarfile.TarFile.extractall"]
["sink","tarfile.open"]
["sink","target"]
["sink","tempfile.mktemp"]
["sink","tempnam"]
["sink","temporaryRedirect"]
["sink","this.app.curl"]
["sink","this.app.mysql.query"]
["sink","this.ctx.app.mysql.query"]
["sink","this.ctx.curl"]
["sink","this.ctx.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]
["sink","this.ctx.oneapi.chairmosn.EchoFacade.echo"]
["sink","this.ctx.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]
["sink","this.ctx.proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","this.ctx.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","this.ctx.proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","this.ctx.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList.override"]
["sink","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","this.ctx.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo.override"]
["sink","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","this.ctx.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum.override"]
["sink","this.oneapi.ccrprod.repayBillQueryFacade.hasHistRepayRecord"]
["sink","this.oneapi.chairmosn.EchoFacade.echo"]
["sink","this.oneapi.insagentprod.AgentToDoQueryFacade.countAnchorDay"]
["sink","this.proxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","this.proxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","this.proxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","this.rpcProxy.AdvisorRankListFacade.queryAdvisorRankList"]
["sink","this.rpcProxy.AdvisorReservoirManagementFacade.getAdvisorReservoirManagementInfo"]
["sink","this.rpcProxy.certificateSendOrderQueryFacade.countAvailableNum"]
["sink","tls.connect"]
["sink","tmpfile"]
["sink","to"]
["sink","tornado.template.Template"]
["sink","touch"]
["sink","traceback.print_exc"]
["sink","transform"]
["sink","undici.fetch"]
["sink","undici.request"]
["sink","unlink"]
["sink","unmarshal"]
["sink","unserialize"]
["sink","update"]
["sink","uri"]
["sink","url"]
["sink","urllib.request.urlopen"]
["sink","urllib.request.urlretrieve"]
["sink","urllib3.request"]
["sink","v-html"]
["sink","validate"]
["sink","verify"]
["sink","vm.Script"]
["sink","vm.compileFunction"]
["sink","vm.runInContext"]
["sink","vm.runInNewContext"]
["sink","vm.runInThisContext"]
["sink","vm2.VM.run"]
["sink","vprintf"]
["sink","webContents.executeJavaScript"]
["sink","webContents.loadURL"]
["sink","webob.Response"]
["sink","whereExp"]
["sink","whereRaw"]
["sink","winston.info"]
["sink","worker_threads.Worker"]
["sink","wp_add_inline_script"]
["sink","wp_die"]
["sink","wp_redirect"]
["sink","wp_remote_get"]
["sink","wp_remote_post"]
["sink","wp_remote_request"]
["sink","wp_safe_remote_get"]
["sink","write"]
["sink","writeString"]
["sink","xml.dom.minidom.parseString"]
["sink","xml.etree.ElementTree.Element.find"]
["sink","xml.etree.ElementTree.Element.findall"]
["sink","xml.etree.ElementTree.parse"]
["sink","xml_parse"]
["sink","xml_parse_into_struct"]
["sink","yaml.dump"]
["sink","yaml.load"]
["sink","yaml.unsafe_load"]
["sink","yaml.unsafe_load_all"]
["sink","yaml_parse"]
["sink","yaml_parse_file"]
["sink","zip_archive.extract"]
["sink","zipfile.ZipFile.extract"]
["sink","zipfile.ZipFile.extractall"]
["source","Accepted"]
["source","ActivatedRoute.params"]
["source","ActivatedRoute.queryParams"]
["source","ActivatedRoute.snapshot.data"]
["source","Args"]
["source","Astro.params"]
["source","BasicAuth"]
["source","Bind"]
["source","BindHeader"]
["source","BindJSON"]
["source","BindQuery"]
["source","BindUri"]
["source","BindWith"]
["source","BindXML"]
["source","BindYAML"]
["source","Body"]
["source","COOKIES"]
["source","ClientIP"]
["source","ContentType"]
["source","Cookie"]
["source","Cookies"]
["source","CookiesNamed"]
["source","Create"]
["source","DefaultPostForm"]
["source","DefaultQuery"]
["source","Deno.args"]
["source","EscapedPath"]
["source","Exec"]
["source","FILES"]
["source","Find"]
["source","Form"]
["source","FormFile"]
["source","FormValue"]
["source","FromIncomingContext"]
["source","FullPath"]
["source","GET"]
["source","Get"]
["source","GetBody"]
["source","GetHeader"]
["source","GetPostForm"]
["source","GetPostFormArray"]
["source","GetPostFormMap"]
["source","GetQuery"]
["source","GetQueryArray"]
["source","GetQueryMap"]
["source","GetRawData"]
["source","GetReqHeaders"]
["source","GetString"]
["source","GetStringMap"]
["source","GetStringMapString"]
["source","GetStringMapStringSlice"]
["source","GetStringSlice"]
["source","Getenv"]
["source","Headers"]
["source","JSON.parse"]
["source","Joins"]
["source","Key"]
["source","MultipartForm"]
["source","MultipartReader"]
["source","MustBindWith"]
["source","NewOutgoingContext"]
["source","Next"]
["source","Open"]
["source","POST"]
["source","Param"]
["source","Params"]
["source","ParseCookie"]
["source","ParseMultipartForm"]
["source","PathValue"]
["source","Payload"]
["source","PostArgs"]
["source","PostForm"]
["source","PostFormArray"]
["source","PostFormMap"]
["source","PostFormValue"]
["source","Queries"]
["source","Query"]
["source","QueryArray"]
["source","QueryMap"]
["source","QueryParam"]
["source","QueryRowx"]
["source","Raw"]
["source","ReadAll"]
["source","ReadFile"]
["source","ReadMessage"]
["source","RecvMsg"]
["source","Referer"]
["source","Request"]
["source","Request.cookie"]
["source","Request.header"]
["source","Request.input"]
["source","Request.query"]
["source","RequestBodyStream"]
["source","RequestHeader"]
["source","RequestURI"]
["source","RoutingKey"]
["source","Save"]
["source","SaveUploadedFile"]
["source","Scan"]
["source","Select"]
["source","Set"]
["source","ShouldBind"]
["source","ShouldBindBodyWith"]
["source","ShouldBindHeader"]
["source","ShouldBindJSON"]
["source","ShouldBindQuery"]
["source","ShouldBindUri"]
["source","ShouldBindWith"]
["source","ShouldBindXML"]
["source","ShouldBindYAML"]
["source","URL.Path"]
["source","URL.Query"]
["source","URL.RawPath"]
["source","URL.RawQuery"]
["source","Unmarshal"]
["source","Update"]
["source","UpdateColumn"]
["source","Updates"]
["source","UserAgent"]
["source","Value"]
["source","Values"]
["source","Vars"]
["source","WebSocket.url"]
["source","Where"]
["source","XAdd"]
["source","XRead"]
["source","YAML.load"]
["source","YAML.parse"]
["source","_COOKIE"]
["source","_FILES"]
["source","_GET"]
["source","_POST"]
["source","_REQUEST"]
["source","_SERVER"]
["source","_SESSION"]
["source","__taint_src"]
["source","aa"]
["source","advisorId"]
["source","apache_request_headers"]
["source","apolloContext.connectionParams"]
["source","args"]
["source","args.Peek"]
["source","args.input"]
["source","argv"]
["source","bedrock.invoke_model"]
["source","body"]
["source","bodyAsBytes"]
["source","call"]
["source","call.metadata.getMap"]
["source","call.request"]
["source","cherrypy.request.headers.get"]
["source","chi.URLParam"]
["source","chi.URLParamFromCtx"]
["source","cloudEvent.data"]
["source","context.bindingData"]
["source","context.invocation_metadata"]
["source","context.params"]
["source","context.peer"]
["source","context.query"]
["source","context.req"]
["source","cookie"]
["source","cookies"]
["source","ctx.Hostname"]
["source","ctx.ParamsInt"]
["source","ctx.PostBody"]
["source","ctx.QueryBool"]
["source","ctx.QueryInt"]
["source","ctx.UserValue"]
["source","ctx.get"]
["source","ctx.headers"]
["source","ctx.ip"]
["source","ctx.ips"]
["source","ctx.params"]
["source","ctx.queries"]
["source","ctx.query"]
["source","ctx.req.files"]
["source","ctx.request"]
["source","ctx.request.body"]
["source","ctx.request.cookies"]
["source","ctx.request.headers"]
["source","ctx.request.params"]
["source","ctx.request.query"]
["source","ctx.request.querystring"]
["source","ctx.request.rawBody"]
["source","ctx.user.userId"]
["source","ctx.userId"]
["source","data"]
["source","debug_port"]
["source","decode_message"]
["source","document.URL"]
["source","document.cookie"]
["source","document.referrer"]
["source","dotenv_values"]
["source","environ"]
["source","event.data"]
["source","event.get_body"]
["source","event.params"]
["source","event.pathParameters"]
["source","event.rawPath"]
["source","event.rawQueryString"]
["source","event.requestContext.http.path"]
["source","execute"]
["source","fetch.body"]
["source","fetch.headers"]
["source","fetch.url"]
["source","file"]
["source","filename"]
["source","files"]
["source","flask.request"]
["source","form"]
["source","formParam"]
["source","fuzzyStr"]
["source","get"]
["source","getAllGetAndPost"]
["source","getAllRequest"]
["source","getArgument"]
["source","getAsString"]
["source","getBodyAsString"]
["source","getCookie"]
["source","getCookies"]
["source","getEntityAsText"]
["source","getEnv"]
["source","getFirst"]
["source","getFormAttribute"]
["source","getHeader"]
["source","getHeaderString"]
["source","getHeaders"]
["source","getInputStream"]
["source","getMessageContext"]
["source","getName"]
["source","getOriginalFilename"]
["source","getParam"]
["source","getParameter"]
["source","getParameterValues"]
["source","getPath"]
["source","getPathInfo"]
["source","getPathParameters"]
["source","getPost"]
["source","getQuery"]
["source","getQueryParameters"]
["source","getQueryParams"]
["source","getQueryString"]
["source","getRawQuery"]
["source","getReader"]
["source","getRelativePath"]
["source","getRequest"]
["source","getRequestHeader"]
["source","getRequestHeaders"]
["source","getRequestPath"]
["source","getRequestURI"]
["source","getRequestUri"]
["source","getRequestedSessionId"]
["source","getServletPath"]
["source","getStringParameter"]
["source","getStringValue"]
["source","getText"]
["source","getUnSafeData"]
["source","getValue"]
["source","get_argument"]
["source","get_arguments"]
["source","get_json"]
["source","getallheaders"]
["source","getenv"]
["source","handle_request"]
["source","header.PeekCookie"]
["source","headers"]
["source","history.state"]
["source","host"]
["source","ini.parse"]
["source","input"]
["source","insecure_channel"]
["source","instId"]
["source","invocation_metadata"]
["source","ioredis.get"]
["source","json"]
["source","kwargs"]
["source","load"]
["source","loaderArgs.params"]
["source","loads"]
["source","localStorage"]
["source","location.hash"]
["source","location.pathname"]
["source","location.search"]
["source","message.data"]
["source","message.key.toString"]
["source","message.value.toString"]
["source","metadata.ValueFromIncomingContext"]
["source","msg.content.toString"]
["source","msg.fields.routingKey"]
["source","msgpack.decode"]
["source","next/headers.cookies"]
["source","next/headers.headers"]
["source","nextRequest.nextUrl.pathname"]
["source","on_event"]
["source","on_message"]
["source","operation.variables"]
["source","options.headers"]
["source","options.path"]
["source","os.Environ"]
["source","os.LookupEnv"]
["source","os.getenv"]
["source","pandas.read_json"]
["source","param"]
["source","params"]
["source","parse_args"]
["source","parse_qs"]
["source","parts"]
["source","path"]
["source","pathParam"]
["source","path_params"]
["source","payload.toString"]
["source","peer.FromContext"]
["source","postMessage.data"]
["source","process.argv"]
["source","process.env"]
["source","protobufjs.Message.decode"]
["source","query_params"]
["source","querystring.parse"]
["source","raw"]
["source","read"]
["source","readEntity"]
["source","read_string"]
["source","readline"]
["source","receive_json"]
["source","receive_text"]
["source","redis.get"]
["source","redis.mget"]
["source","redis.xread"]
["source","req.body"]
["source","req.cookies"]
["source","req.file"]
["source","req.files"]
["source","req.get"]
["source","req.headers"]
["source","req.hostname"]
["source","req.ip"]
["source","req.ips"]
["source","req.method"]
["source","req.originalUrl"]
["source","req.params"]
["source","req.query"]
["source","req.route.path"]
["source","req.url"]
["source","request"]
["source","request.COOKIES.get"]
["source","request.GET.get"]
["source","request.META.get"]
["source","request.POST.get"]
["source","request.args.get"]
["source","request.body"]
["source","request.cookies"]
["source","request.cookies.get"]
["source","request.decodedPath"]
["source","request.form.get"]
["source","request.getAttribute"]
["source","request.getClientIp"]
["source","request.getContent"]
["source","request.getCookieParams"]
["source","request.getHeaderLine"]
["source","request.getJSON"]
["source","request.getJsonVar"]
["source","request.getParsedBody"]
["source","request.getPayload"]
["source","request.getQueryParam"]
["source","request.getQueryParams"]
["source","request.getRawBody"]
["source","request.getRawInput"]
["source","request.getRequestTarget"]
["source","request.getServerParam"]
["source","request.getServerParams"]
["source","request.getUploadedFiles"]
["source","request.getUri"]
["source","request.get_body_argument"]
["source","request.get_body_arguments"]
["source","request.get_cookie"]
["source","request.get_data"]
["source","request.get_header"]
["source","request.get_media"]
["source","request.get_param"]
["source","request.get_param_as_json"]
["source","request.get_query_argument"]
["source","request.get_secure_cookie"]
["source","request.get_signed_cookie"]
["source","request.headers"]
["source","request.headers.get"]
["source","request.info.host"]
["source","request.info.referrer"]
["source","request.match_info.get"]
["source","request.matchdict.get"]
["source","request.nextUrl.searchParams"]
["source","request.params"]
["source","request.params.get"]
["source","request.path_params.get"]
["source","request.payload"]
["source","request.query"]
["source","request.query_params.get"]
["source","request.query_params.getlist"]
["source","request.raw.headers"]
["source","request.raw.url"]
["source","request.toArray"]
["source","requestMessage"]
["source","resolveInfo.variableValues"]
["source","route.query"]
["source","searchParams.get"]
["source","sessionStorage"]
["source","set"]
["source","socket.handshake.auth"]
["source","socket.handshake.query"]
["source","sql"]
["source","stream"]
["source","sys.stdin.read"]
["source","taint_src"]
["source","test_a"]
["source","this.ctx.args"]
["source","this.ctx.params"]
["source","this.ctx.queries"]
["source","this.ctx.query"]
["source","this.ctx.request"]
["source","this.ctx.request.body"]
["source","this.ctx.request.cookies"]
["source","this.ctx.request.headers"]
["source","this.ctx.request.params"]
["source","this.ctx.request.query"]
["source","this.ctx.user.userId"]
["source","this.ctx.userId"]
["source","this.route.params"]
["source","this.route.query"]
["source","uri"]
["source","uri.LastPathSegment"]
["source","url.parse.query"]
["source","urlopen"]
["source","useLocation"]
["source","useParams"]
["source","useRoute.params"]
["source","useRoute.query"]
["source","useSearchParams"]
["source","userId"]
["source","value"]
["source","values"]
["source","view_args"]
["source","window.location.href"]
["source","window.name"]
["source","wp_get_raw_referer"]
`
    .trim()
    .split('\n'),
}

const inventories: Record<PackName, Inventory> = {
  ai_agent: {
    sources: [
      ['mcpToolRequest.params.arguments', 'MCP tools/call arguments supplied by a remote client'],
      ['mcpResourceResult.contents', 'MCP resource contents returned by a remote server'],
      ['openaiFunctionCall.arguments', 'Model-produced function-call arguments'],
      ['anthropicToolUse.input', 'Anthropic tool-use input object'],
      ['langchainToolCall.args', 'LangChain ToolCall arguments'],
      ['bedrockToolUse.input', 'Amazon Bedrock tool-use input object'],
    ],
    sinks: [
      [
        'mcpClient.callTool',
        'NodejsAgentToolExecution',
        ['0'],
        'mcpClient.callTool({ name: "fixture-tool", arguments: { value: $V } });',
        'Remote MCP tool invocation',
        ['tool-call'],
      ],
      [
        'langchainTool.invoke',
        'NodejsAgentToolExecution',
        ['0'],
        'langchainTool.invoke($V);',
        'LangChain tool invocation',
        ['tool-call'],
      ],
      [
        'mcpClient.readResource',
        'NodejsAgentResourceSelection',
        ['0'],
        'mcpClient.readResource({ uri: $V });',
        'Remote MCP resource URI selection',
        [],
      ],
      [
        'isolatedContext.eval',
        'NodejsAgentSandboxCode',
        ['0'],
        'isolatedContext.eval($V);',
        'isolated-vm Context code evaluation',
        ['sandbox-source'],
      ],
      [
        'isolate.compileScript',
        'NodejsAgentSandboxCode',
        ['0'],
        'isolate.compileScript($V);',
        'isolated-vm Isolate script compilation',
        ['sandbox-source'],
      ],
      [
        'quickjsContext.evalCode',
        'NodejsAgentSandboxCode',
        ['0'],
        'quickjsContext.evalCode($V);',
        'quickjs-emscripten code evaluation',
        ['sandbox-source'],
      ],
      [
        'langchainSqlDatabase.run',
        'NodejsAgentRawSql',
        ['0'],
        'langchainSqlDatabase.run($V);',
        'LangChain SQLDatabase raw SQL',
        ['sql-statement'],
      ],
      [
        'lanceQuery.where',
        'NodejsAgentRawSql',
        ['0'],
        'lanceQuery.where($V);',
        'LanceDB SQL filter predicate',
        ['sql-statement'],
      ],
      [
        'kysely.sql.raw',
        'NodejsAgentRawSql',
        ['0'],
        'kysely.sql.raw($V);',
        'Kysely unescaped SQL fragment',
        ['sql-statement'],
      ],
      [
        'duckdbConnection.run',
        'NodejsAgentRawSql',
        ['0'],
        'duckdbConnection.run($V);',
        'DuckDB Node connection SQL execution',
        ['sql-statement'],
      ],
      [
        'undiciPool.request',
        'NodejsAgentOutboundRequest',
        ['0'],
        'undiciPool.request({ path: $V, method: "GET" });',
        'Undici Pool request path and options',
        ['outbound-request'],
      ],
      [
        'ofetch.raw',
        'NodejsAgentOutboundRequest',
        ['0'],
        'ofetch.raw($V);',
        'ofetch raw-response outbound request',
        ['outbound-request'],
      ],
      [
        'gotScraping',
        'NodejsAgentOutboundRequest',
        ['0'],
        'gotScraping({ url: $V });',
        'got-scraping outbound URL',
        ['outbound-request'],
      ],
      [
        'execaCommandSync',
        'NodejsAgentPosixShell',
        ['0'],
        'execaCommandSync($V, { shell: true });',
        'Execa command execution with an explicit shell',
        ['posix-shell-word'],
      ],
      [
        'nodePty.spawn',
        'NodejsAgentExecutableSelection',
        ['0'],
        'nodePty.spawn($V, [], {});',
        'node-pty executable selection',
        [],
      ],
      [
        'pug.compileClient',
        'NodejsAgentTemplateSource',
        ['0'],
        'pug.compileClient($V);',
        'Pug client template compilation',
        ['template-source'],
      ],
      [
        'eta.compile',
        'NodejsAgentTemplateSource',
        ['0'],
        'eta.compile($V);',
        'Eta template compilation',
        ['template-source'],
      ],
      [
        'squirrelly.compile',
        'NodejsAgentTemplateSource',
        ['0'],
        'squirrelly.compile($V);',
        'Squirrelly template compilation',
        ['template-source'],
      ],
    ],
    sanitizers: [
      [
        'tool-call',
        'nodeAgentPolicy.allowedToolInput',
        0,
        3,
        '$V',
        '$V',
        'Application contract: validate the complete tool input against the fixed tool schema and authorization policy; return a new approved value or throw.',
      ],
      [
        'sandbox-source',
        'nodeAgentPolicy.allowedSandboxSource',
        3,
        6,
        '$V',
        '$V',
        'Application contract: return only a source string from an approved finite program set, otherwise throw.',
      ],
      [
        'sql-statement',
        'nodeAgentPolicy.allowedSqlStatement',
        6,
        3,
        '$V',
        '$V',
        'Application contract: return only an approved SQL statement or predicate for the configured database and principal, otherwise throw.',
      ],
      [
        'outbound-request',
        'nodeAgentPolicy.allowedOutboundTarget',
        11,
        3,
        '$V',
        '$V',
        'Application contract: validate URL and resolved addresses against an outbound allowlist, including redirects and the configured Pool origin; return an approved target or throw.',
      ],
      [
        'posix-shell-word',
        'shellQuote.quote',
        13,
        3,
        '[$V]',
        '"printf %s " + $V',
        'shell-quote POSIX quoting of one argument in a fixed command; excludes executable selection, cmd.exe and PowerShell.',
      ],
      [
        'template-source',
        'nodeAgentPolicy.allowedTemplateSource',
        15,
        3,
        '$V',
        '$V',
        'Application contract: return only a template from an approved finite template set, otherwise throw.',
      ],
    ],
    otherArguments: [
      [1, 'langchainTool.invoke("fixed-example", { configurable: { fixtureValue: input } });'],
      [3, 'isolatedContext.eval("1 + 1", { timeout: input });'],
      [6, 'langchainSqlDatabase.run("SELECT 1", input);'],
      [11, 'ofetch.raw("https://example.invalid/fixed", { headers: { "X-Fixture": input } });'],
      [13, 'execaCommandSync("printf fixed-example", { shell: true, env: { FIXTURE: input } });'],
      [15, 'pug.compileClient("p fixed-example", { filename: input });'],
    ],
  },
  storage_rpc: {
    sources: [
      ['awsS3Event.Records', 'AWS S3 notification records, including remote object keys'],
      ['azureQueueMessage.messageText', 'Azure Storage queue message text'],
      ['gcsObjectEvent.name', 'Cloud Storage event object name'],
      ['connectRequest.message', 'Connect RPC unary interceptor request message'],
      ['trpcResolver.input', 'tRPC resolver input after transport decoding'],
      ['grpcUnaryCall.request', 'grpc-js unary server request payload'],
    ],
    sinks: [
      [
        's3.DeleteObjectCommand',
        'NodejsStorageObjectSelection',
        ['0'],
        'new s3.DeleteObjectCommand({ Bucket: "fixture-bucket", Key: $V });',
        'AWS SDK v3 object deletion command',
        ['object-key'],
      ],
      [
        's3.CopyObjectCommand',
        'NodejsStorageObjectSelection',
        ['0'],
        'new s3.CopyObjectCommand({ Bucket: "fixture-bucket", Key: $V, CopySource: "fixture-source/key" });',
        'AWS SDK v3 object copy command',
        ['object-key'],
      ],
      [
        'blobClient.downloadToFile',
        'NodejsStorageFilesystemPath',
        ['0'],
        'blobClient.downloadToFile($V);',
        'Azure Blob download destination path',
        ['archive-path'],
      ],
      [
        'gcsFile.download',
        'NodejsStorageFilesystemPath',
        ['0'],
        'gcsFile.download({ destination: $V });',
        'Google Cloud Storage local destination',
        ['archive-path'],
      ],
      [
        'tar.x',
        'NodejsStorageFilesystemPath',
        ['0'],
        'tar.x({ file: "fixture.tar", cwd: $V });',
        'node-tar extraction destination',
        ['archive-path'],
      ],
      [
        'unzipper.Extract',
        'NodejsStorageFilesystemPath',
        ['0'],
        'unzipper.Extract({ path: $V });',
        'unzipper extraction destination',
        ['archive-path'],
      ],
      [
        'yauzl.open',
        'NodejsStorageArchiveSelection',
        ['0'],
        'yauzl.open($V, {}, callback);',
        'yauzl ZIP archive file selection',
        [],
      ],
      [
        'connect.createConnectTransport',
        'NodejsRpcOutboundTarget',
        ['0'],
        'connect.createConnectTransport({ baseUrl: $V, httpVersion: "1.1" });',
        'Connect Node outbound transport base URL',
        ['rpc-target'],
      ],
      [
        'thrift.createConnection',
        'NodejsRpcOutboundTarget',
        ['0'],
        'thrift.createConnection($V, 9090);',
        'Thrift outbound host selection',
        ['rpc-target'],
      ],
      [
        'jayson.Client.http',
        'NodejsRpcOutboundTarget',
        ['0'],
        'jayson.Client.http($V);',
        'Jayson JSON-RPC HTTP endpoint',
        ['rpc-target'],
      ],
      [
        'pgPromiseDatabase.any',
        'NodejsStoragePostgresQuery',
        ['0'],
        'pgPromiseDatabase.any($V);',
        'pg-promise raw query text',
        ['pg-identifier'],
      ],
      [
        'typeormManager.query',
        'NodejsStoragePostgresQuery',
        ['0'],
        'typeormManager.query($V);',
        'TypeORM manager raw query on PostgreSQL',
        ['pg-identifier'],
      ],
      [
        'nodeFsPromises.cp',
        'NodejsStorageFilesystemPath',
        ['1'],
        'nodeFsPromises.cp("fixture-source", $V);',
        'Node fs/promises copy destination',
        ['archive-path'],
      ],
      [
        'fsExtra.outputFile',
        'NodejsStorageFilesystemPath',
        ['0'],
        'fsExtra.outputFile($V, "fixed-example");',
        'fs-extra file output destination',
        ['archive-path'],
      ],
      [
        'libxmljs2.parseXml',
        'NodejsStorageXmlText',
        ['0'],
        'libxmljs2.parseXml($V, { noent: true, dtdload: true });',
        'libxmljs2 XML input with entity processing enabled',
        ['xml-text'],
      ],
      [
        'xpath.select',
        'NodejsStorageXPathExpression',
        ['0'],
        'xpath.select($V, xmlDocument);',
        'XPath selector expression',
        [],
      ],
      [
        'htmlResponse.write',
        'NodejsStorageHtmlText',
        ['0'],
        'htmlResponse.write($V);',
        'Node HTTP response HTML body',
        ['html-text'],
      ],
      ['unsafeHTML', 'NodejsStorageHtmlText', ['0'], 'unsafeHTML($V);', 'Lit unsafeHTML directive', ['html-text']],
    ],
    sanitizers: [
      [
        'object-key',
        'nodeStoragePolicy.allowedObjectKey',
        0,
        10,
        '$V',
        '$V',
        'Application contract: authorize the normalized object key within the fixed bucket and tenant prefix; return a new approved key or throw.',
      ],
      [
        'archive-path',
        'nodeStoragePolicy.confinedLocalPath',
        2,
        10,
        '$V',
        '$V',
        'Application contract: enforce the configured local root, symlink policy and path normalization; return an approved path or throw. Archive member safety remains a separate obligation.',
      ],
      [
        'rpc-target',
        'nodeRpcPolicy.allowedEndpoint',
        9,
        10,
        '$V',
        '$V',
        'Application contract: authorize scheme, host, port and resolved destination, including redirect policy; return an approved endpoint or throw.',
      ],
      [
        'pg-identifier',
        'pgPromise.as.name',
        10,
        15,
        '$V',
        '"SELECT " + $V + " FROM fixture_table"',
        'pg-promise identifier formatting for a PostgreSQL identifier position; excludes arbitrary SQL, XPath and authorization.',
      ],
      [
        'xml-text',
        'xmlEscape',
        14,
        15,
        '$V',
        '"<root>" + $V + "</root>"',
        'xml-escape for XML element text in a fixed document; excludes whole documents, XPath expressions and external entity policy.',
      ],
      [
        'html-text',
        'escapeGoat.htmlEscape',
        16,
        15,
        '$V',
        '"<p>" + $V + "</p>"',
        'escape-goat HTML text encoding in a fixed element; excludes script, style, URL and template-source contexts.',
      ],
    ],
    otherArguments: [
      [2, 'blobClient.downloadToFile("fixture-output", 0, input);'],
      [6, 'yauzl.open("fixture.zip", { lazyEntries: input }, callback);'],
      [8, 'thrift.createConnection("example.invalid", 9090, { connect_timeout: input });'],
      [10, 'pgPromiseDatabase.any("SELECT $1", [input]);'],
      [11, 'typeormManager.query("SELECT $1", [input]);'],
      [13, 'fsExtra.outputFile("fixture-output", input);'],
    ],
  },
}

function sha(text: string): string {
  return createHash('sha256').update(text).digest('hex')
}

function digest(values: Iterable<string>): string {
  return sha([...new Set(values)].sort().join('\n'))
}

function parse(text: string): unknown {
  return JSON.parse(text.replace(/^\uFEFF/, ''))
}

function readPacks(file: string): Pack[] {
  const value = parse(fs.readFileSync(file, 'utf8'))
  return (Array.isArray(value) ? value : [value]) as Pack[]
}

function packPath(name: PackName): string {
  return path.join(root, `resource/example-rule-config/rule_config_js_${name}_ext14.json`)
}

function sanitizerId(name: PackName, suffix: string): string {
  return `ext14.js.${name}.${suffix}`
}

function entries(pack: Pack): { kind: Kind; rule: Rule }[] {
  const flatten = (group: Rule[] | Record<string, Rule[]> | undefined) =>
    Array.isArray(group) ? group : Object.values(group || {}).flat()
  return (['source', 'sink', 'sanitizer'] as Kind[]).flatMap((kind) =>
    flatten(kind === 'source' ? pack.sources : kind === 'sink' ? pack.sinks : pack.sanitizers)
      .filter((rule) => rule && typeof rule === 'object')
      .map((rule) => ({ kind, rule }))
  )
}

// Keep independent projections: changing a checker, attribute, scope, arity or
// receiver cannot disguise signature reuse. Even an absent receiver has an
// explicit empty-string projection. JSON tuples avoid delimiter ambiguity.
function identities(kind: Kind, rule: Rule): string[] {
  return [
    ...(rule.fsig
      ? [JSON.stringify([kind, rule.fsig]), JSON.stringify(['callee', rule.calleeType || '', rule.fsig])]
      : []),
    ...(kind === 'source' && rule.path ? [JSON.stringify(['source', rule.path])] : []),
    ...(kind === 'sanitizer' && rule.id ? [JSON.stringify(['sanitizer-id', rule.id])] : []),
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

function git(repository: string, args: string[]): string {
  const result = spawnSync('git', ['-c', 'core.longpaths=true', '-C', repository, ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: 30000,
  })
  assert.ifError(result.error)
  assert.strictEqual(result.status, 0, result.stderr)
  return result.stdout
}

function discoverPacks(value: unknown): Pack[] {
  if (!value || typeof value !== 'object') return []
  const record = value as Record<string, unknown>
  if (
    !Array.isArray(value) &&
    ['sources', 'sinks', 'sanitizers'].some((key) => record[key] && typeof record[key] === 'object')
  )
    return [value as Pack]
  return Object.values(value).flatMap(discoverPacks)
}

function referenceInventory(readLive = true) {
  const prior = new Set(historicalSnapshot.keys)
  assert.strictEqual(prior.size, historicalSnapshot.keys.length, 'duplicate portable projections')
  assert.strictEqual(digest(prior), historicalSnapshot.inventorySHA256, 'corrupt portable inventory')
  const track = path.resolve(root, '../..')
  const manifestPath = process.env.YASA_PR72_MANIFEST || path.join(track, 'pr-deliverables/GIT_MANIFEST.json')
  if (!readLive || !fs.existsSync(manifestPath)) {
    if (readLive) assert.notStrictEqual(process.env.YASA_REQUIRE_ALL_REFERENCES, '1', 'live manifest required')
    return { prior, mode: 'snapshot', audit: historicalSnapshot.rows as AuditRow[], manifestCommits: 70 }
  }
  const manifestText = fs.readFileSync(manifestPath, 'utf8')
  const manifest = parse(manifestText) as { base_commit: string; patches: { worktree: string; commit: string }[] }
  assert.ok(Array.isArray(manifest.patches) && manifest.patches.length >= 70, 'incomplete historical manifest')
  assert.strictEqual(new Set(manifest.patches.map((row) => row.commit)).size, manifest.patches.length)
  assert.strictEqual(manifest.base_commit, historicalSnapshot.baseCommit)
  const repository = process.env.YASA_PR72_REPOSITORY || path.join(track, 'YASA-Engine')
  const baseline = process.env.YASA_BASELINE_ROOT || path.join(track, 'worktrees/baseline')
  assert.ok(fs.existsSync(repository) && fs.existsSync(baseline), 'present manifest requires accessible history')
  assert.strictEqual(git(baseline, ['rev-parse', 'HEAD']).trim(), manifest.base_commit, 'baseline revision drift')
  const live = new Set<string>()
  const audit: AuditRow[] = []
  const inspect = (label: string, commit: string, names: string[], read: (name: string) => string) => {
    const local = new Set<string>()
    const content: string[] = []
    let ruleConfigFiles = 0
    let invalidJSON = 0
    let ruleCount = 0
    for (const name of names.sort()) {
      const text = read(name)
      let value: unknown
      try {
        value = parse(text)
      } catch {
        invalidJSON++
        continue
      }
      const packs = discoverPacks(value)
      if (!packs.length) continue
      ruleConfigFiles++
      content.push(`${name}:${sha(text)}`)
      for (const pack of packs)
        for (const { kind, rule } of entries(pack)) {
          ruleCount++
          for (const key of identities(kind, rule)) {
            local.add(key)
            live.add(key)
          }
        }
    }
    const row = {
      label,
      commit,
      jsonFiles: names.length,
      invalidJSON,
      ruleConfigFiles,
      ruleCount,
      projections: local.size,
      contentSHA256: sha(content.join('\n')),
      inventorySHA256: digest(local),
    }
    const snapshot = historicalSnapshot.rows.find(
      (candidate) => candidate.label === label && candidate.commit === commit
    )
    if (snapshot && label !== 'PR71-working') {
      // The semantic digest is stable across checkout CRLF conversion. Raw
      // content receipts are logged separately and never used to omit files.
      for (const key of [
        'jsonFiles',
        'invalidJSON',
        'ruleConfigFiles',
        'ruleCount',
        'projections',
        'inventorySHA256',
      ] as const)
        assert.strictEqual(row[key], snapshot[key], `${label}: incomplete live ${key}`)
    }
    audit.push(row)
  }
  const tracked = git(baseline, ['ls-files', '-z'])
    .split('\0')
    .filter((name) => name.endsWith('.json'))
  inspect('baseline', manifest.base_commit, tracked, (name) => fs.readFileSync(path.join(baseline, name), 'utf8'))
  // Never trust the manifest's file list: enumerate every changed JSON from
  // every commit itself, including PR4, PR6 and configuration test fixtures.
  for (const row of manifest.patches) {
    const names = git(repository, [
      'diff-tree',
      '--no-commit-id',
      '--name-only',
      '-r',
      '--diff-filter=AMR',
      '-z',
      `${row.commit}^`,
      row.commit,
      '--',
      '*.json',
    ])
      .split('\0')
      .filter(Boolean)
    inspect(path.basename(row.worktree).toUpperCase(), row.commit, names, (name) =>
      git(repository, ['show', `${row.commit}:${name}`])
    )
  }
  const pr71 = path.resolve(root, '../pr71/resource/example-rule-config')
  if (fs.existsSync(pr71))
    inspect(
      'PR71-working',
      'working-tree',
      fs.readdirSync(pr71).filter((name) => name.endsWith('.json')),
      (name) => fs.readFileSync(path.join(pr71, name), 'utf8')
    )
  for (const expected of historicalSnapshot.rows.filter((row) => row.label !== 'PR71-working'))
    assert.ok(
      audit.some((row) => row.label === expected.label && row.commit === expected.commit),
      `missing ${expected.label}`
    )
  // Every required historical row was verified above. PR71 is optional and
  // may change concurrently; retain its previously observed projections as
  // well as newly observed keys when its directory is absent or changes.
  for (const key of live) prior.add(key)
  fs.writeFileSync(
    path.join(artifacts, 'manifest-receipt.json'),
    JSON.stringify(
      {
        path: manifestPath,
        manifestSHA256: sha(manifestText),
        manifestCommits: manifest.patches.length,
        inventorySHA256: digest(prior),
        projections: prior.size,
        liveProjections: live.size,
        audit,
      },
      null,
      2
    )
  )
  return { prior, mode: 'manifest', audit, manifestCommits: manifest.patches.length }
}

function render(template: string, value: string): string {
  return template.replace(/\$V/g, () => value)
}

function cases(name: PackName): FixtureCase[] {
  const inventory = inventories[name]
  const result: FixtureCase[] = []
  const call = (sink: number, value: string) => `${render(inventory.sinks[sink][3], value)} // PR72_SINK`
  for (const [sourceIndex, [source]] of inventory.sources.entries())
    for (const [sink] of inventory.sinks.entries())
      result.push({
        name: `raw_s${sourceIndex + 1}_k${sink + 1}`,
        source,
        sink,
        body: `const input = ${source}; // PR72_SOURCE\n${call(sink, 'input')}`,
      })
  for (const [sink] of inventory.sinks.entries()) {
    const source = inventory.sources[sink % 6][0]
    result.push({
      name: `clean_sink_${sink + 1}`,
      source,
      sink,
      clean: true,
      body: `const unrelated = ${source}; // PR72_SOURCE\n${call(sink, '"fixed-example"')}`,
    })
  }
  for (const [index, [, fsig, sink, wrongSink, inputValue, contextualValue]] of inventory.sanitizers.entries()) {
    const source = inventory.sources[index][0]
    const prefix = `const input = ${source}; // PR72_SOURCE\n`
    const filtered = render(contextualValue, 'filtered')
    const input = render(inputValue, 'input')
    result.push(
      {
        name: `return_${index + 1}`,
        source,
        sink,
        sanitizer: index,
        body: `${prefix}const filtered = ${fsig}(${input}); // PR72_SANITIZER\n${call(sink, filtered)}`,
      },
      {
        name: `wrong_context_${index + 1}`,
        source,
        sink: wrongSink,
        body: `${prefix}const filtered = ${fsig}(${input});\n${call(wrongSink, 'filtered')}`,
      },
      {
        name: `ignored_return_${index + 1}`,
        source,
        sink,
        body: `${prefix}${fsig}(${input});\n${call(sink, 'input')}`,
      },
      {
        name: `wrong_arity_${index + 1}`,
        source,
        sink,
        body: `${prefix}const filtered = ${fsig}(${input}, "extra");\n${call(sink, filtered)}`,
      },
      {
        name: `clean_return_${index + 1}`,
        source,
        sink,
        clean: true,
        body: `const unrelated = ${source}; // PR72_SOURCE\nconst filtered = ${fsig}(${render(inputValue, '"fixed-example"')});\n${call(sink, filtered)}`,
      }
    )
  }
  for (const [index, [sink, text]] of inventory.otherArguments.entries()) {
    const source = inventory.sources[index][0]
    result.push({
      name: `clean_other_argument_${index + 1}`,
      source,
      sink,
      clean: true,
      body: `const input = ${source}; // PR72_SOURCE\n${text} // PR72_SINK`,
    })
  }
  return result
}

function fixture(name: PackName, language: Language, testCase: FixtureCase, index: number): string {
  // Matching entrypoints at this base has a substring fallback. A unique
  // numeric prefix plus separators prevents return_1 matching clean_return_1.
  testCase.file = `pr72_${String(index).padStart(3, '0')}_${testCase.name}.${language}`
  const typed = language === 'ts' ? ': any' : ''
  const modules: Record<PackName, Record<string, string>> = {
    ai_agent: {
      kysely: 'kysely',
      nodePty: 'node-pty',
      pug: 'pug',
      squirrelly: 'squirrelly',
      shellQuote: 'shell-quote',
    },
    storage_rpc: {
      s3: '@aws-sdk/client-s3',
      tar: 'tar',
      unzipper: 'unzipper',
      yauzl: 'yauzl',
      connect: '@connectrpc/connect-node',
      thrift: 'thrift',
      jayson: 'jayson',
      nodeFsPromises: 'node:fs/promises',
      fsExtra: 'fs-extra',
      libxmljs2: 'libxmljs2',
      xpath: 'xpath',
      escapeGoat: 'escape-goat',
    },
  }
  const imports = Object.entries(modules[name]).map(
    ([local, module]) => `const ${local} = require(${JSON.stringify(module)});`
  )
  if (name === 'ai_agent')
    imports.push(
      'const ofetch = require("ofetch").ofetch;',
      'const execaCommandSync = require("execa").execaCommandSync;',
      'const gotScraping = require("got-scraping").gotScraping;'
    )
  else
    imports.push(
      'const pgPromise = require("pg-promise")();',
      'const xmlEscape = require("xml-escape");',
      'const unsafeHTML = require("lit/directives/unsafe-html.js").unsafeHTML;'
    )
  const roots = new Set<string>()
  for (const [source] of inventories[name].sources) roots.add(source.split('.')[0])
  for (const [fsig] of inventories[name].sinks) roots.add(fsig.split('.')[0])
  for (const [, fsig] of inventories[name].sanitizers) roots.add(fsig.split('.')[0])
  for (const local of [
    ...Object.keys(modules[name]),
    'ofetch',
    'execaCommandSync',
    'gotScraping',
    'pgPromise',
    'xmlEscape',
    'unsafeHTML',
  ])
    roots.delete(local)
  roots.add('callback')
  roots.add('xmlDocument')
  const parameters = [...roots].map((parameter) => parameter + typed).join(', ')
  const text = `${imports.join('\n')}\nfunction run(${parameters}) {\n${testCase.body}\n}\nmodule.exports = { run };\n`
  const lines = text.split('\n')
  testCase.sourceLine = lines.findIndex((line) => line.includes('// PR72_SOURCE')) + 1
  testCase.sinkLine = lines.findIndex((line) => line.includes('// PR72_SINK')) + 1
  testCase.sanitizerLine = lines.findIndex((line) => line.includes('// PR72_SANITIZER')) + 1
  testCase.text = text
  return text
}

function tags(finding: Finding): SanitizerTag[] {
  return finding.matchedSanitizerTags ? JSON.parse(finding.matchedSanitizerTags) : []
}

function basename(uri: string): string {
  return path.posix.basename(decodeURIComponent(uri).replace(/\\/g, '/'))
}

function assertExactTrace(testCase: FixtureCase, finding: Finding, fsig: string): void {
  const lines = testCase.text!.split('\n')
  const sourceLine = testCase.sourceLine!
  const sinkLine = testCase.sinkLine!
  const expected: { line: number; column: number; affected: string; tag: string }[] = [
    { line: sourceLine, column: 15, affected: testCase.source, tag: 'SOURCE:' },
    { line: sourceLine, column: 7, affected: 'input', tag: 'Var Pass:' },
  ]
  if (testCase.body.includes('const filtered ='))
    expected.push({
      line: sourceLine + 1,
      column: 7,
      affected: 'filtered',
      tag: 'Var Pass:',
    })
  expected.push({ line: sinkLine, column: 1, affected: fsig, tag: 'SINK:' })
  const steps = finding.codeFlows[0].threadFlows[0].locations.map((step) => step.location.physicalLocation)
  assert.deepStrictEqual(
    steps.map((step) => ({
      file: basename(step.artifactLocation.uri),
      line: step.region.startLine,
      column: step.region.startColumn,
      endLine: step.region.endLine,
      endColumn: step.region.endColumn,
      // Normalize only the platform-dependent filename prefix; preserve every
      // ordered trace step, affected symbol, tag, source line and source column.
      snippet: step.region.snippet!.text.split('\n').slice(1).join('\n'),
    })),
    expected.map(({ line, column, affected, tag }) => ({
      file: testCase.file,
      line,
      column,
      endLine: line,
      endColumn: lines[line - 1].indexOf(';') + 1,
      snippet: `  AffectedNodeName: ${affected}\n  ${line}:  ${tag}  ${lines[line - 1]}\n`,
    })),
    `exact ordered SARIF trace for ${testCase.file}`
  )
}

// Fixtures are inert text: the analyzer parses them; no SDK, shell command,
// network request, archive extraction or dynamically supplied program runs.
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
    '--analyzer',
    'JavaScriptAnalyzer',
    '--entrypointMode',
    'ONLY_CUSTOM',
    '--report',
    output,
    '--workerCount',
    '1',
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
    maxBuffer: 32 * 1024 * 1024,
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
  assert.strictEqual(summary.entryPointCount, expectedEntries, 'CLI dropped fixture entrypoints')
  assert.strictEqual(summary.skippedEntryPointCount || 0, 0, 'CLI skipped entrypoints')
  assert.strictEqual(summary.parallelWorkers, 1)
  assert.strictEqual(summary.fileCount, expectedEntries)
  assert.strictEqual(summary.language, 'javascript')
  assert.strictEqual(summary.markedSourceCount, rules[0].sources.TaintSource.length ? expectedEntries : 0)
  const sarifPath = path.join(output, 'report.sarif')
  let findings: Finding[] = []
  if (fs.existsSync(sarifPath)) {
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    assert.strictEqual(sarif.version, '2.1.0')
    assert.strictEqual(sarif.runs.length, 1)
    assert.ok(Array.isArray(sarif.runs[0].results))
    findings = sarif.runs[0].results
  }
  assert.strictEqual(summary.findingCount, findings.length, 'SARIF and scan summary disagree')
  if (findings.length) assert.ok(fs.existsSync(sarifPath), 'missing nonempty SARIF report')
  fs.writeFileSync(
    path.join(output, 'measurement.json'),
    JSON.stringify(
      {
        durationMs,
        entrypoints: expectedEntries,
        findings: findings.length,
        sarifPresent: fs.existsSync(sarifPath),
        summary,
      },
      null,
      2
    )
  )
  return { findings, durationMs, directory: output, summary }
}

describe('Extended JS/TS enterprise RuleConfigs batch 14', function () {
  this.timeout(1800000)
  let inventory: ReturnType<typeof referenceInventory>
  before(() => {
    fs.mkdirSync(artifacts, { recursive: true })
    inventory = referenceInventory()
  })

  it('audits all 70 manifest commits, baseline test fixtures and every available PR71 example config', () => {
    assert.ok(inventory.manifestCommits >= 70)
    const rows = inventory.audit.filter((row) => row.label !== 'PR71-working')
    assert.ok(rows.length >= 71)
    for (const label of [
      'baseline',
      'PR4',
      'PR6',
      'PR29',
      'PR36',
      'PR43',
      'PR51',
      'PR55',
      'PR61',
      'PR62',
      'PR63',
      'PR64',
      'PR65',
      'PR66',
      'PR70',
    ])
      assert.ok(
        rows.some((row) => row.label === label),
        label
      )
    assert.strictEqual(rows.find((row) => row.label === 'baseline')!.jsonFiles, 554)
    assert.strictEqual(rows.find((row) => row.label === 'baseline')!.ruleConfigFiles, 22)
    if (process.env.YASA_REQUIRE_ALL_REFERENCES === '1') assert.strictEqual(inventory.mode, 'manifest')
  })

  it('validates the complete portable snapshot independently of live files', () => {
    const portable = referenceInventory(false)
    assert.strictEqual(portable.mode, 'snapshot')
    assert.strictEqual(portable.prior.size, historicalSnapshot.keys.length)
    assert.strictEqual(portable.audit.filter((row) => row.label !== 'PR71-working').length, 71)
    assert.strictEqual(digest(portable.prior), historicalSnapshot.inventorySHA256)
    assertUnique(
      packNames.flatMap((name) => entries(readPacks(packPath(name))[0])),
      portable.prior
    )
    fs.writeFileSync(
      path.join(artifacts, 'dedup-portable.json'),
      JSON.stringify(
        { inventorySHA256: digest(portable.prior), projections: portable.prior.size, audit: portable.audit },
        null,
        2
      )
    )
  })

  it('contains 60 rules and 120 independent projections with zero internal or historical collisions', () => {
    const all = packNames.flatMap((name) => entries(readPacks(packPath(name))[0]))
    assert.strictEqual(all.length, 60)
    const keys = assertUnique(all, inventory.prior)
    assert.strictEqual(keys.size, 120)
    fs.writeFileSync(path.join(artifacts, 'batch-projections.json'), JSON.stringify([...keys].sort(), null, 2))
  })

  it('rejects reused signatures, source paths, empty or typed receivers and sanitizer IDs', () => {
    const historical = new Set([
      ...identities('sink', { fsig: 'prior.call' }),
      ...identities('source', { path: 'prior.input', scopeFunc: 'first' }),
      ...identities('sanitizer', { fsig: 'prior.filter', id: 'prior.id', calleeType: 'Receiver' }),
    ])
    for (const [kind, rule] of [
      ['sink', { fsig: 'prior.call', args: ['1'], argNum: 7, attribute: 'Changed', calleeType: 'Different' }],
      ['sanitizer', { fsig: 'prior.call', id: 'new.id' }],
      ['source', { path: 'prior.input', scopeFunc: 'second', scopeFile: 'different' }],
      ['source', { fsig: 'prior.filter', calleeType: 'Receiver' }],
      ['sanitizer', { fsig: 'fresh.filter', id: 'prior.id' }],
    ] as [Kind, Rule][])
      assert.throws(() => assertUnique([{ kind, rule }], historical), /historical duplicate/)
    assert.throws(
      () =>
        assertUnique([
          { kind: 'sink', rule: { fsig: 'fresh.call' } },
          { kind: 'sink', rule: { fsig: 'fresh.call', args: ['2'] } },
        ]),
      /batch self-duplicate/
    )
    assert.notDeepStrictEqual(
      identities('sink', { fsig: 'c', calleeType: 'a:b' }),
      identities('sink', { fsig: 'b:c', calleeType: 'a' })
    )
  })

  for (const name of packNames)
    describe(name, () => {
      const pack = readPacks(packPath(name))[0]
      const specification = inventories[name]
      it('has the exact 6-source / 18-sink / 6-sanitizer inventory and registered checker', () => {
        assert.strictEqual(readPacks(packPath(name)).length, 1)
        assert.deepStrictEqual(Object.keys(pack).sort(), ['checkerIds', 'sanitizers', 'sinks', 'sources'])
        assert.deepStrictEqual(pack.checkerIds, ['taint_flow_js_input'])
        const registrations = JSON.parse(
          fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8')
        )
        for (const id of [...pack.checkerIds, 'sanitizer']) {
          const registration = registrations.find((row: { checkerId: string }) => row.checkerId === id)
          assert.ok(registration, `unregistered checker: ${id}`)
          assert.ok(fs.existsSync(path.join(root, 'src', registration.checkerPath)))
        }
        assert.deepStrictEqual(Object.keys(pack.sources), ['TaintSource'])
        assert.deepStrictEqual(Object.keys(pack.sinks), ['FuncCallTaintSink'])
        assert.deepStrictEqual(Object.keys(pack.sanitizers), ['FunctionCallSanitizer'])
        assert.deepStrictEqual(
          [
            pack.sources.TaintSource.length,
            pack.sinks.FuncCallTaintSink.length,
            (pack.sanitizers as Record<string, Rule[]>).FunctionCallSanitizer.length,
          ],
          [6, 18, 6]
        )
        assert.deepStrictEqual(
          pack.sources.TaintSource.map((rule) => rule.path),
          specification.sources.map(([source]) => source)
        )
        assert.deepStrictEqual(
          pack.sinks.FuncCallTaintSink,
          specification.sinks.map(([fsig, attribute, args, , , ids]) => ({
            fsig,
            argNum: -1,
            args,
            attribute,
            ...(ids.length ? { sanitizerIds: ids.map((id) => sanitizerId(name, id)) } : {}),
          }))
        )
        assert.deepStrictEqual(
          (pack.sanitizers as Record<string, Rule[]>).FunctionCallSanitizer,
          specification.sanitizers.map(([suffix, fsig]) => ({
            id: sanitizerId(name, suffix),
            sanitizerType: 'FunctionCallSanitizer',
            sanitizerScenario: returnScenario,
            fsig,
            argNum: 1,
            args: ['0'],
          }))
        )
      })

      for (const { kind, rule } of entries(pack))
        it(`validates schema, context and freshness: ${kind} ${rule.path || rule.fsig}`, () => {
          const keys =
            kind === 'source'
              ? ['path', 'scopeFile', 'scopeFunc']
              : kind === 'sink'
                ? ['fsig', 'argNum', 'args', 'attribute']
                : ['id', 'sanitizerType', 'sanitizerScenario', 'fsig', 'argNum', 'args']
          if (rule.sanitizerIds) keys.push('sanitizerIds')
          assert.deepStrictEqual(Object.keys(rule).sort(), keys.sort())
          assert.match((rule.path || rule.fsig)!, /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/)
          for (const key of identities(kind, rule)) assert.ok(!inventory.prior.has(key), key)
          if (kind === 'source') {
            assert.strictEqual(rule.scopeFile, 'all')
            assert.strictEqual(rule.scopeFunc, 'all')
          } else {
            assert.ok(rule.args!.length && rule.args!.every((arg) => /^\d+$/.test(arg)))
            assert.strictEqual(new Set(rule.args).size, rule.args!.length)
            assert.ok(Number.isInteger(rule.argNum))
          }
          if (kind === 'sink') {
            assert.ok(rule.attribute!.startsWith('Nodejs'))
            assert.strictEqual(rule.argNum, -1)
            for (const id of rule.sanitizerIds || [])
              assert.strictEqual(
                (pack.sanitizers as Record<string, Rule[]>).FunctionCallSanitizer.filter((san) => san.id === id).length,
                1
              )
          }
          if (kind === 'sanitizer') {
            assert.strictEqual(rule.sanitizerType, 'FunctionCallSanitizer')
            assert.strictEqual(rule.sanitizerScenario, returnScenario)
            assert.strictEqual(rule.argNum, 1)
            assert.deepStrictEqual(rule.args, ['0'])
            assert.ok(rule.id!.startsWith(`ext14.js.${name}.`))
            const contexts = pack.sinks.FuncCallTaintSink.filter((sink) => sink.sanitizerIds?.includes(rule.id!))
            assert.ok(contexts.length > 0 && contexts.length < 18)
            assert.strictEqual(new Set(contexts.map((sink) => sink.attribute)).size, 1)
          }
        })

      it('loads canonical groups and all IDs through the production RuleConfig, Checker and SanitizerChecker', () => {
        const script = `const assert = require('assert'); const fs = require('fs');
const Config = require(${JSON.stringify(path.join(root, 'src/config.ts'))});
Config.ruleConfigFile = ${JSON.stringify(packPath(name))};
Config.logDir = ${JSON.stringify(path.join(artifacts, `loader-${name}/logs/yasa`))}; Config.logLevel = 'error';
const Rules = require(${JSON.stringify(path.join(root, 'src/checker/common/rules-basic-handler.ts'))});
const Checker = require(${JSON.stringify(path.join(root, 'src/checker/common/checker.ts'))});
const SanitizerChecker = require(${JSON.stringify(path.join(root, 'src/checker/sanitizer/sanitizer-checker.ts'))});
const packs = JSON.parse(fs.readFileSync(Config.ruleConfigFile, 'utf8'));
Rules.initRules(); Rules.setPreprocessReady(true);
const checker = new Checker(undefined, 'taint_flow_js_input');
const sanitizers = packs[0].sanitizers.FunctionCallSanitizer;
assert.deepStrictEqual(Rules.getRules(), packs);
assert.deepStrictEqual(checker.checkerRuleConfigContent, packs[0]);
assert.deepStrictEqual(SanitizerChecker.findAllSanitizers(), sanitizers);
for (const sanitizer of sanitizers) assert.deepStrictEqual(SanitizerChecker.findSanitizerByIds([sanitizer.id]), [sanitizer]);
assert.deepStrictEqual(SanitizerChecker.findSanitizerByIds(['missing.id']), []);
console.log('Loaded 30 unchanged rules and six canonical sanitizers');`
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

      for (const language of languages)
        describe(`real JavaScriptAnalyzer CLI, .${language}`, () => {
          const matrix = cases(name)
          let production: ScanResult
          let noSources: ScanResult
          let noSanitizers: ScanResult
          before(() => {
            assert.strictEqual(matrix.length, 162)
            assert.strictEqual(matrix.filter((testCase) => testCase.clean).length, 30)
            const directory = fs.mkdtempSync(path.join(artifacts, `${name}-${language}-`))
            const project = path.join(directory, 'project')
            fs.mkdirSync(project)
            // Generate every fixture before scanning. Each project is monolingual;
            // JS and TS exercise identical cases, rather than alternating coverage.
            for (const [index, testCase] of matrix.entries()) {
              const text = fixture(name, language, testCase, index)
              fs.writeFileSync(path.join(project, testCase.file!), text)
            }
            assert.ok(
              matrix.every(
                (testCase) => matrix.filter((candidate) => candidate.file!.includes(testCase.file!)).length === 1
              )
            )
            const configured = readPacks(packPath(name))
            configured[0].entrypoints = matrix.map((testCase) => ({ filePath: testCase.file!, functionName: 'run' }))
            fs.writeFileSync(path.join(directory, 'cases.json'), JSON.stringify(matrix, null, 2))
            production = runCLI(project, path.join(directory, 'production'), configured, matrix.length)
            const withoutSources = JSON.parse(JSON.stringify(configured)) as Pack[]
            withoutSources[0].sources = { TaintSource: [] }
            noSources = runCLI(project, path.join(directory, 'without-sources'), withoutSources, matrix.length)
            const withoutSanitizers = JSON.parse(JSON.stringify(configured)) as Pack[]
            withoutSanitizers[0].sanitizers = { FunctionCallSanitizer: [] }
            noSanitizers = runCLI(project, path.join(directory, 'without-sanitizers'), withoutSanitizers, matrix.length)
            fs.writeFileSync(
              path.join(artifacts, `${name}-${language}-latest.json`),
              JSON.stringify(
                {
                  directory,
                  language,
                  cases: matrix.length,
                  cleanControls: matrix.filter((testCase) => testCase.clean).length,
                  production: {
                    count: production.findings.length,
                    tagged: production.findings.filter((finding) => tags(finding).length).length,
                    durationMs: production.durationMs,
                  },
                  withoutSources: { count: noSources.findings.length, durationMs: noSources.durationMs },
                  withoutSanitizers: { count: noSanitizers.findings.length, durationMs: noSanitizers.durationMs },
                },
                null,
                2
              )
            )
          })

          it('preserves raw SARIF multiplicity: production 138, sources removed 0, sanitizers removed 132', () => {
            // This unmodified base retains sanitized findings. Captured returns
            // emit two results, carrying one and two copies of the evidence tag.
            // Assert raw SARIF; never normalize away findings to improve a count.
            assert.strictEqual(production.findings.length, 138)
            assert.deepStrictEqual(noSources.findings, [])
            assert.strictEqual(noSanitizers.findings.length, 132)
            assert.strictEqual(production.findings.filter((finding) => tags(finding).length).length, 12)
            assert.ok(noSanitizers.findings.every((finding) => tags(finding).length === 0))
          })

          for (const testCase of matrix)
            it(`${testCase.name}: ${testCase.clean ? 'zero false positives' : testCase.sanitizer !== undefined ? 'exact contextual return evidence' : 'exact untagged trace'}`, () => {
              const select = (findings: Finding[]) =>
                findings.filter(
                  (finding) => basename(finding.locations[0].physicalLocation.artifactLocation.uri) === testCase.file
                )
              const observed = select(production.findings)
              const untagged = select(noSanitizers.findings)
              assert.deepStrictEqual(select(noSources.findings), [])
              if (testCase.clean) {
                assert.deepStrictEqual(observed, [], testCase.file)
                assert.deepStrictEqual(untagged, [], testCase.file)
                return
              }
              const sanitizer =
                testCase.sanitizer === undefined ? undefined : specification.sanitizers[testCase.sanitizer]
              assert.strictEqual(
                observed.length,
                sanitizer ? 2 : 1,
                `${testCase.file}: unexpected production multiplicity`
              )
              assert.strictEqual(untagged.length, 1, `${testCase.file}: unexpected ablation multiplicity`)
              const id = sanitizer && sanitizerId(name, sanitizer[0])
              assert.deepStrictEqual(
                observed.map((finding) => tags(finding).map((tag) => tag.id)).sort((a, b) => a.length - b.length),
                id ? [[id], [id, id]] : [[]]
              )
              assert.deepStrictEqual(tags(untagged[0]), [])
              for (const finding of [...observed, ...untagged]) {
                const [fsig, attribute] = specification.sinks[testCase.sink]
                assert.strictEqual(finding.sinkInfo.sinkRule, fsig)
                assert.deepStrictEqual(finding.sinkInfo.sinkAttribute, [attribute])
                assert.strictEqual(finding.locations.length, 1)
                const location = finding.locations[0].physicalLocation
                assert.strictEqual(location.region.startLine, testCase.sinkLine)
                assert.strictEqual(basename(location.artifactLocation.uri), testCase.file)
                assert.strictEqual(finding.codeFlows.length, 1)
                assert.strictEqual(finding.codeFlows[0].threadFlows.length, 1)
                assertExactTrace(testCase, finding, fsig)
              }
              if (sanitizer)
                for (const tag of observed.flatMap(tags)) {
                  assert.strictEqual(tag.sanitizerType, 'FunctionCallSanitizer')
                  assert.strictEqual(tag.sanitizerScenario, returnScenario)
                  assert.strictEqual(tag.beginLine, testCase.sanitizerLine)
                  assert.strictEqual(basename(tag.fileName), testCase.file)
                  assert.ok(tag.codeSnippet.includes(sanitizer[1]))
                }
            })
        })
    })

  describe('JS/TS parity', () => {
    it('measures identical full matrices, counts, contextual evidence and clean controls for both packs', () => {
      const receipts = packNames.map((name) => {
        const [js, ts] = languages.map((language) =>
          JSON.parse(fs.readFileSync(path.join(artifacts, `${name}-${language}-latest.json`), 'utf8'))
        )
        for (const row of [js, ts])
          assert.deepStrictEqual(
            [
              row.cases,
              row.cleanControls,
              row.production.count,
              row.production.tagged,
              row.withoutSources.count,
              row.withoutSanitizers.count,
            ],
            [162, 30, 138, 12, 0, 132]
          )
        return { name, js, ts }
      })
      fs.writeFileSync(path.join(artifacts, 'parity.json'), JSON.stringify(receipts, null, 2))
    })
  })
})
