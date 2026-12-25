import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

const scriptDirectory = dirname(fileURLToPath(import.meta.url))
const repositoryRoot = resolve(scriptDirectory, '..')
const workflowPath = resolve(repositoryRoot, '.github', 'workflows', 'release.yml')
const workflow = await readFile(workflowPath, 'utf8')
const ciWorkflowPath = resolve(repositoryRoot, '.github', 'workflows', 'ci.yml')
const ciWorkflow = await readFile(ciWorkflowPath, 'utf8')
const titleWorkflowPath = resolve(repositoryRoot, '.github', 'workflows', 'pr-title.yml')
const titleWorkflow = await readFile(titleWorkflowPath, 'utf8')
const workflowsDirectory = resolve(repositoryRoot, '.github', 'workflows')
const workflows = await Promise.all(
  (await readdir(workflowsDirectory))
    .filter((file) => /\.ya?ml$/.test(file))
    .sort()
    .map(async (file) => ({ file: `.github/workflows/${file}`, text: await readFile(resolve(workflowsDirectory, file), 'utf8') })),
)
const readRepositoryFile = (path) => readFile(resolve(repositoryRoot, path), 'utf8')
const dockerfile = await readRepositoryFile('Dockerfile')
const packageJson = JSON.parse(await readRepositoryFile('package.json'))
const docsPackageJson = JSON.parse(await readRepositoryFile('docs/package.json'))
const nodeVersionFile = await readRepositoryFile('.node-version')
const makefile = await readRepositoryFile('Makefile')
const goMod = await readRepositoryFile('go.mod')
const developmentGuidePath = 'docs/src/content/docs/maintainers/development.md'
const developmentGuide = await readRepositoryFile(developmentGuidePath)
const golangciLintVersion = await readRepositoryFile('.golangci-lint-version')
const contributingGuide = await readRepositoryFile('docs/src/content/docs/maintainers/contributing.md')
const renovate = JSON.parse(await readRepositoryFile('renovate.json'))
const thirdPartyLicenses = await readRepositoryFile('THIRD_PARTY_LICENSES.md')
const releaseManifestScript = await readRepositoryFile('scripts/generate-release-manifest.sh')
const naabuModuleVersionsVerifier = await readRepositoryFile('scripts/verify-naabu-module-versions.sh')
const scanScriptPath = 'scripts/scan-image-vulnerabilities.sh'
const scanScript = await readRepositoryFile(scanScriptPath)
const naabuAllowlist = await readRepositoryFile('scripts/naabu-vulncheck-allowlist.txt')
const naabuBehaviorsPath = 'scripts/naabu-reviewed-behaviors.txt'
const naabuBehaviors = await readRepositoryFile(naabuBehaviorsPath)
const grypeConfig = await readRepositoryFile('.grype.yaml')
const composeScript = await readRepositoryFile('scripts/verify-compose-deployment.sh')
const binaryImageScript = await readRepositoryFile('scripts/verify-release-image-binary.sh')
const prebuiltFrontendTest = await readRepositoryFile('scripts/test-prebuilt-frontend-fails-closed.sh')
const lintBaseScript = await readRepositoryFile('scripts/resolve-lint-base.sh')
const scannerSandboxVerifier = await readRepositoryFile('scripts/verify-scanner-sandbox.sh')
const scannerNaabuSource = await readRepositoryFile('internal/scanner/naabu.go')
const sandboxSource = await readRepositoryFile('internal/sandbox/sandbox.go')
const scannerPidSelector = await readRepositoryFile('scripts/scanner-pid-selector.sh')
const scannerProcessHold = await readRepositoryFile('scripts/scanner-process-hold.sh')

async function createLintBaseFixture({ withParent = true, originMain = 'head' } = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-lint-base-'))
  const scripts = join(directory, 'scripts')
  const fakeBin = join(directory, 'fake-bin')
  await mkdir(scripts)
  await mkdir(fakeBin)
  await writeFile(join(directory, 'Makefile'), await readRepositoryFile('Makefile'))
  await writeFile(join(directory, '.golangci-lint-version'), 'v2.14.0\n')
  const resolverPath = join(scripts, 'resolve-lint-base.sh')
  await writeFile(resolverPath, lintBaseScript)
  await chmod(resolverPath, 0o755)

  const fakeGo = join(fakeBin, 'go')
  await writeFile(fakeGo, [
    '#!/bin/sh',
    'if [ "${1:-}" = env ] && [ "${2:-}" = GOVERSION ]; then',
    '  printf "%s\\n" go1.27.2',
    '  exit 0',
    'fi',
    'printf "%s\\n" "$@" > "$CAPTURE_ARGS"',
    '',
  ].join('\n'))
  await chmod(fakeGo, 0o755)

  const git = (args) => execFileSync('git', args, { cwd: directory, encoding: 'utf8' }).trim()
  git(['init', '--quiet', '--initial-branch=main'])
  git(['config', 'user.email', 'lint-base@example.invalid'])
  git(['config', 'user.name', 'Lint Base Fixture'])
  await writeFile(join(directory, 'source.go'), 'package fixture\n')
  git(['add', 'source.go'])
  git(['-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'base'])
  const base = git(['rev-parse', 'HEAD'])
  let parent = base
  let head = base
  if (withParent) {
    await writeFile(join(directory, 'source.go'), 'package fixture\n\n// changed\n')
    git(['add', 'source.go'])
    git(['-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'change'])
    parent = git(['rev-parse', 'HEAD'])
    await writeFile(join(directory, 'source.go'), 'package fixture\n\n// changed again\n')
    git(['add', 'source.go'])
    git(['-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'second change'])
    head = git(['rev-parse', 'HEAD'])
  }
  const remoteMain = { base, parent, head }[originMain]
  if (!remoteMain) throw new Error(`unknown fixture origin/main: ${originMain}`)
  git(['update-ref', 'refs/remotes/origin/main', remoteMain])

  return {
    directory,
    base,
    parent,
    head,
    async run(base) {
      const capture = join(directory, 'go-args')
      const env = { ...process.env, PATH: `${fakeBin}:${process.env.PATH}`, CAPTURE_ARGS: capture }
      if (base === undefined) delete env.GOLANGCI_LINT_BASE
      else env.GOLANGCI_LINT_BASE = base
      const result = spawnSync('make', ['lint-go'], { cwd: directory, env, encoding: 'utf8' })
      let args = ''
      try {
        args = await readFile(capture, 'utf8')
      } catch (error) {
        if (error.code !== 'ENOENT') throw error
      }
      return { ...result, args }
    },
  }
}

async function assertLintBase(t, fixtureOptions, requestedBase, expectedCommit = 'parent') {
  const fixture = await createLintBaseFixture(fixtureOptions)
  t.after(() => rm(fixture.directory, { recursive: true, force: true }))
  const result = await fixture.run(requestedBase)
  const expectedBase = fixture[expectedCommit]
  assert.equal(result.status, 0, result.stderr || result.stdout)
  assert.ok(result.args.includes(`--new-from-rev=${expectedBase}`), `golangci-lint args were: ${result.args}`)
  assert.ok(!result.args.includes(`--new-from-rev=${fixture.head}`), 'the selected base must not be HEAD')
}

test('lint-go resolves a nonempty diff base for CI and local runs', async (t) => {
  await t.test('empty workflow_dispatch base with origin/main at HEAD uses HEAD^', async (t) => {
    await assertLintBase(t, {}, '', 'parent')
  })

  await t.test('unset base on a detached/local run uses HEAD^', async (t) => {
    const fixture = await createLintBaseFixture()
    t.after(() => rm(fixture.directory, { recursive: true, force: true }))
    const result = await fixture.run(undefined)
    assert.equal(result.status, 0, result.stderr || result.stdout)
    assert.ok(result.args.includes(`--new-from-rev=${fixture.parent}`), `golangci-lint args were: ${result.args}`)
  })

  await t.test('a pull request keeps its supplied base commit', async (t) => {
    const fixture = await createLintBaseFixture()
    t.after(() => rm(fixture.directory, { recursive: true, force: true }))
    const result = await fixture.run(fixture.base)
    assert.equal(result.status, 0, result.stderr || result.stdout)
    assert.ok(result.args.includes(`--new-from-rev=${fixture.base}`), `golangci-lint args were: ${result.args}`)
    assert.ok(!result.args.includes(`--new-from-rev=${fixture.head}`), 'the supplied PR base must not be HEAD')
  })

  await t.test('an unavailable push-before object uses the fetched main merge base', async (t) => {
    const fixture = await createLintBaseFixture({ originMain: 'base' })
    t.after(() => rm(fixture.directory, { recursive: true, force: true }))
    const result = await fixture.run('0000000000000000000000000000000000000000')
    assert.equal(result.status, 0, result.stderr || result.stdout)
    assert.ok(result.args.includes(`--new-from-rev=${fixture.base}`), `golangci-lint args were: ${result.args}`)
    assert.ok(!result.args.includes(`--new-from-rev=${fixture.head}`), 'the fallback must not resolve to HEAD')
  })

  await t.test('a root commit fails before invoking golangci-lint', async (t) => {
    const fixture = await createLintBaseFixture({ withParent: false })
    t.after(() => rm(fixture.directory, { recursive: true, force: true }))
    const result = await fixture.run('')
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /could not find a non-HEAD golangci-lint base; HEAD must have a parent commit/)
    assert.equal(result.args, '', 'the linter must not be called with an empty diff')
  })
})

const jobsStart = workflow.indexOf('\njobs:\n')
assert.notEqual(jobsStart, -1, 'release workflow is missing its jobs')
const workflowHeader = workflow.slice(0, jobsStart)
const jobsSection = workflow.slice(jobsStart)
const jobNames = [...jobsSection.matchAll(/^ {2}([A-Za-z0-9_-]+):\n/gm)].map((match) => match[1])
const ciJobsStart = ciWorkflow.indexOf('\njobs:\n')
assert.notEqual(ciJobsStart, -1, 'CI workflow is missing its jobs')
const ciJobsSection = ciWorkflow.slice(ciJobsStart)

function jobBlock(name) {
  const marker = `\n  ${name}:\n`
  const start = jobsSection.indexOf(marker)
  assert.notEqual(start, -1, `release workflow is missing the ${name} job`)
  const bodyStart = start + marker.length
  const nextJob = /^ {2}[A-Za-z0-9_-]+:/gm
  nextJob.lastIndex = bodyStart
  const next = nextJob.exec(jobsSection)
  return jobsSection.slice(bodyStart, next?.index ?? jobsSection.length)
}

function ciJobBlock(name) {
  const marker = `\n  ${name}:\n`
  const start = ciJobsSection.indexOf(marker)
  assert.notEqual(start, -1, `CI workflow is missing the ${name} job`)
  const bodyStart = start + marker.length
  const nextJob = /^ {2}[A-Za-z0-9_-]+:/gm
  nextJob.lastIndex = bodyStart
  const next = nextJob.exec(ciJobsSection)
  return ciJobsSection.slice(bodyStart, next?.index ?? ciJobsSection.length)
}

function stepBlock(job, name) {
  const marker = `      - name: ${name}\n`
  const start = job.indexOf(marker)
  assert.notEqual(start, -1, `release workflow is missing the step ${name}`)
  const next = job.indexOf('\n      - ', start + marker.length)
  return job.slice(start, next === -1 ? job.length : next)
}

function needsOf(job) {
  const match = /^ {4}needs: (?:\[([^\]]*)\]|(\S+))$/m.exec(job)
  if (!match) return []
  return (match[1] ?? match[2]).split(',').map((need) => need.trim()).filter(Boolean)
}

// jobsOf, stepsOf, and permissionsOf read any workflow with the two-space
// indentation that these workflows use.
function jobsOf(text) {
  const start = text.indexOf('\njobs:\n')
  assert.notEqual(start, -1, 'workflow is missing its jobs')
  const section = text.slice(start)
  const keys = [...section.matchAll(/^ {2}([A-Za-z0-9_-]+):\n/gm)]
  return keys.map((key, index) => ({
    name: key[1],
    block: section.slice(key.index + key[0].length, keys[index + 1]?.index ?? section.length),
  }))
}

function stepsOf(job) {
  return job.split(/^(?= {6}- )/m).filter((step) => step.startsWith('      - '))
}

// The permissions block at the given indentation: an object of scopes, or
// the string of a shorthand such as write-all. null when there is none.
function permissionsOf(text, indent) {
  const pad = ' '.repeat(indent)
  const match = new RegExp(`^${pad}permissions:(.*)$`, 'm').exec(text)
  if (!match) return null
  if (match[1].trim()) return match[1].trim()
  const scopes = {}
  for (const line of text.slice(match.index + match[0].length + 1).split('\n')) {
    if (new RegExp(`^${pad}  #`).test(line)) continue
    const scope = new RegExp(`^${pad}  ([a-z-]+): (read|write|none)$`).exec(line)
    if (!scope) break
    scopes[scope[1]] = scope[2]
  }
  return scopes
}

function writeScopes(permissions) {
  if (typeof permissions === 'string') return permissions === 'read-all' || permissions === '{}' ? [] : [permissions]
  return Object.entries(permissions).filter(([, level]) => level === 'write').map(([scope]) => scope)
}

function workflowScriptPaths(block) {
  return [...block.matchAll(/(?:^|\s)(?:bash\s+)?\.\/(scripts\/[A-Za-z0-9_./-]+\.sh)\b/gm)].map((match) => match[1])
}

async function calledScripts(initialPaths) {
  const paths = new Set()
  const pending = [...initialPaths]
  while (pending.length > 0) {
    const path = pending.pop()
    if (paths.has(path)) continue
    paths.add(path)
    const source = await readRepositoryFile(path)
    const directory = dirname(path)
    for (const match of source.matchAll(/\$[A-Za-z_][A-Za-z0-9_]*\/([A-Za-z0-9_./-]+\.sh)\b/g)) {
      const child = resolve(directory, match[1]).slice(repositoryRoot.length + 1)
      if (child.startsWith('scripts/') && !paths.has(child)) pending.push(child)
    }
  }
  return [...paths]
}

function literalImagesStartedByDocker(source) {
  const collapsed = withoutComments(source).replace(/\\\r?\n[ \t]*/g, ' ')
  const images = []
  const valueOptions = new Set(['--add-host', '--cap-add', '--cap-drop', '--cpus', '--device', '--entrypoint', '--env', '-e', '--health-cmd', '--hostname', '--ipc', '--memory', '--mount', '--name', '--network', '--platform', '--pids-limit', '--publish', '-p', '--restart', '--runtime', '--security-opt', '--tmpfs', '--user', '-u', '--volume', '-v', '--workdir', '-w'])
  for (const match of collapsed.matchAll(/\bdocker\s+(?:run|create|pull)\b/g)) {
    const end = collapsed.slice(match.index).search(/[\n;|&]/)
    const invocation = collapsed.slice(match.index, end < 0 ? undefined : match.index + end)
    const words = invocation.match(/"[^"\n]*"|'[^'\n]*'|[^\s]+/g) ?? []
    for (let index = 2; index < words.length; index++) {
      const word = words[index].replace(/^['"]|['"]$/g, '')
      if (word.startsWith('-')) {
        if (!word.includes('=') && valueOptions.has(word)) index++
        continue
      }
      if (word.startsWith('$') || word.includes('${{')) break
      if (/^[A-Za-z0-9][A-Za-z0-9._/-]*:[A-Za-z0-9][A-Za-z0-9._-]*(?:@sha256:[0-9a-f]{64})?$/.test(word)) images.push(word)
      break
    }
  }
  return images
}

function withoutComments(text) {
  return text.replace(/^\s*#.*$/gm, '')
}

// The dependencies that Renovate's custom managers extract from a file, with
// the manager and package names that packageRules match.
function renovateCustomDependencies(file, text, config = renovate) {
  const dependencies = []
  for (const manager of config.customManagers) {
    const patterns = manager.managerFilePatterns.map((pattern) => {
      const match = /^\/(.*)\/([a-z]*)$/.exec(pattern)
      assert.ok(match, `managerFilePatterns entry ${pattern} is not a /regex/`)
      return new RegExp(match[1], match[2])
    })
    if (!patterns.some((pattern) => pattern.test(file))) continue
    for (const matchString of manager.matchStrings) {
      for (const { groups } of text.matchAll(new RegExp(matchString, 'g'))) {
        const depName = groups.depName ?? manager.depNameTemplate
        dependencies.push({
          manager: `custom.${manager.customType}`,
          datasource: manager.datasourceTemplate,
          depName,
          packageName: manager.packageNameTemplate?.replaceAll('{{{depName}}}', depName) ?? depName,
          currentValue: groups.currentValue,
          currentDigest: groups.currentDigest,
        })
      }
    }
  }
  return dependencies
}

// The dependencies that Renovate's custom managers extract from a file.
function renovateDependencies(file, text, config = renovate) {
  return renovateCustomDependencies(file, text, config)
    .map(({ datasource, depName, currentValue, currentDigest }) => ({ datasource, depName, currentValue, currentDigest }))
}

// The dependency field that each packageRules matcher in renovate.json
// compares. matchPackageNames compares the package that Renovate looks up,
// which a built-in manager may name differently from the dependency.
const renovateRuleSubjects = {
  matchManagers: 'manager',
  matchDatasources: 'datasource',
  matchDepNames: 'depName',
  matchPackageNames: 'packageName',
  matchDepTypes: 'depType',
}

// Whether a packageRule applies to a dependency: Renovate requires every
// matcher in the rule to accept it. This models exact names and /regex/
// patterns, and fails on a matcher or pattern form it does not model.
function renovateRuleApplies(rule, dependency) {
  return Object.keys(rule).filter((key) => key.startsWith('match')).every((key) => {
    assert.ok(Object.hasOwn(renovateRuleSubjects, key), `the workflow test does not model the Renovate matcher ${key}`)
    const value = dependency[renovateRuleSubjects[key]]
    return value !== undefined && rule[key].some((pattern) => {
      const regex = /^\/(.*)\/([a-z]*)$/.exec(pattern)
      if (regex) return new RegExp(regex[1], regex[2]).test(value)
      assert.doesNotMatch(pattern, /^!|[*?{}[\]]/, `the workflow test does not model the Renovate pattern ${pattern}`)
      return pattern === value
    })
  })
}

// The settings that the packageRules in renovate.json give a dependency.
// Rules apply in order, so a later rule overrides an earlier one.
function renovateRuleSettings(dependency, config = renovate) {
  const settings = {}
  for (const rule of config.packageRules.filter((candidate) => renovateRuleApplies(candidate, dependency))) {
    for (const [key, value] of Object.entries(rule)) {
      if (!key.startsWith('match') && key !== 'description') settings[key] = value
    }
  }
  return settings
}

function dockerfileArgFrom(source, name) {
  const matches = [...source.matchAll(new RegExp(`^ARG ${name}=(\\S+)$`, 'gm'))]
  assert.equal(matches.length, 1, `Dockerfile must define ARG ${name} exactly once`)
  return matches[0][1]
}

function dockerfileArg(name) {
  return dockerfileArgFrom(dockerfile, name)
}

function releaseImageBuildStep(workflowText = workflow) {
  const images = jobsOf(workflowText).filter(({ name }) => name === 'image')
  assert.equal(images.length, 1, 'release workflow must define exactly one image job')
  const image = images[0]
  const builds = stepsOf(image.block).filter((step) => /^ {6}- name: Build and push image$/m.test(step))
  assert.equal(builds.length, 1, 'release image job must define exactly one Build and push image step')
  assert.match(builds[0], /^ {8}uses: docker\/build-push-action@/m,
    'Build and push image must be the Docker image build action')
  const buildActions = [...image.block.matchAll(/docker\/build-push-action@/g)]
  assert.equal(buildActions.length, 1, 'release image job must define exactly one Docker image build action')
  return builds[0]
}

const reviewedReleaseImageInputNames = new Set([
  'context', 'push', 'no-cache', 'platforms', 'tags', 'labels', 'build-args',
  'provenance', 'sbom', 'target', 'file', 'dockerfile-inline',
])

function releaseImageActionInputs(workflowText = workflow) {
  const build = releaseImageBuildStep(workflowText)
  const stepLines = build.replace(/\r\n/g, '\n').split('\n')
  assert.equal(stepLines[0], '      - name: Build and push image',
    'release image build step must use the reviewed plain name field')
  const stepFields = new Map()
  let inputStart = -1
  let inputEnd = stepLines.length
  for (let index = 1; index < stepLines.length; index++) {
    const line = stepLines[index]
    if (!line.trim() || /^\s*#/.test(line)) continue
    if (inputStart > 0 && /^ {9,}\S/.test(line)) continue
    const field = /^ {8}([a-z][a-z0-9-]*):(?:[ \t]*(.*))?$/.exec(line)
    assert.ok(field, 'unsupported release image build step syntax at line: ' + line)
    const [, name, rawValue = ''] = field
    assert.ok(['uses', 'id', 'with'].includes(name), 'unreviewed release image build step field: ' + name)
    assert.ok(!stepFields.has(name), 'release image build step must not define duplicate ' + name + ' fields')
    const value = rawValue.replace(/[ \t]+#.*$/, '').trim()
    stepFields.set(name, value)
    if (name === 'with') {
      assert.equal(value, '', 'release image build step with field must use the reviewed block form')
      inputStart = index + 1
      inputEnd = stepLines.length
    }
  }
  assert.equal(stepFields.get('uses')?.startsWith('docker/build-push-action@'), true,
    'Build and push image must use the Docker image build action')
  assert.match(stepFields.get('uses'), /^docker\/build-push-action@[0-9a-f]{40}$/,
    'release image build action must use an immutable pinned revision')
  assert.equal(stepFields.get('id'), 'push', 'release image build step must retain its reviewed id')
  assert.ok(inputStart > 0, 'release image build action must define exactly one with block')
  for (let index = inputStart; index < stepLines.length; index++) {
    if (/^ {8}\S/.test(stepLines[index]) && !/^\s*#/.test(stepLines[index])) {
      inputEnd = index
      break
    }
  }
  const lines = stepLines.slice(inputStart, inputEnd)
  const inputs = new Map()
  let index = 0
  while (index < lines.length) {
    const line = lines[index]
    if (!line.trim() || /^\s*#/.test(line)) {
      index++
      continue
    }

    const entry = /^ {10}([a-z][a-z0-9-]*):(?:[ \t]*(.*))?$/.exec(line)
    assert.ok(entry, 'unsupported release image action input syntax at line: ' + line)
    const [, name, rawValue = ''] = entry
    assert.ok(reviewedReleaseImageInputNames.has(name), 'unreviewed release image action input: ' + name)
    assert.notEqual(name, 'dockerfile-inline', 'release image build must not add an inline Dockerfile input')
    assert.ok(!inputs.has(name), 'release image build action must not define duplicate ' + name + ' inputs')
    const value = rawValue.replace(/[ \t]+#.*$/, '').trim()

    if (name === 'build-args') {
      assert.equal(value, '|', 'release build-args must use the reviewed literal block form')
      const argumentLines = []
      index++
      while (index < lines.length && /^ {12}\S/.test(lines[index])) {
        const argument = lines[index].slice(12)
        assert.ok(!/["'&*]/.test(argument), 'quoted or aliased build-arg syntax is not reviewed')
        argumentLines.push(argument)
        index++
      }
      assert.ok(argumentLines.length > 0, 'release build-args block must not be empty')
      inputs.set(name, argumentLines.join('\n'))
      continue
    }

    assert.ok(!/^["'[{|>]/.test(value), 'quoted, flow, or multiline release action values are not reviewed: ' + name)
    assert.ok(!/(?:^|\s)[&*][A-Za-z0-9_-]+/.test(value), 'YAML anchors and aliases are not reviewed: ' + name)
    inputs.set(name, value)
    index++
  }
  return inputs
}

function releaseImageInput(workflowText, inputName) {
  return releaseImageActionInputs(workflowText).get(inputName)
}

function releaseImageDockerfilePath(workflowText = workflow) {
  const inputs = releaseImageActionInputs(workflowText)
  const context = inputs.get('context')
  assert.equal(context, '.', 'release image build must use the static repository root as its context')
  const file = inputs.get('file')
  assert.ok(file === undefined || file === 'Dockerfile',
    'release image build must use Dockerfile at the root of its repository context')
  assert.equal(inputs.get('dockerfile-inline'), undefined,
    'release image build must not add an inline Dockerfile input')
  return file ?? 'Dockerfile'
}

function releaseImageBuildArgs(workflowText = workflow) {
  const buildArgs = releaseImageActionInputs(workflowText).get('build-args')
  assert.ok(buildArgs, 'release image build must define its Docker build arguments')
  const entries = new Map()
  for (const line of buildArgs.split('\n')) {
    const entry = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line)
    assert.ok(entry, 'unreviewed release Docker build argument: ' + line)
    assert.ok(!entries.has(entry[1]), 'release image build must not define duplicate build argument ' + entry[1])
    entries.set(entry[1], entry[2])
  }
  assert.ok(entries.size > 0, 'release image build arguments must not be empty')
  return Object.fromEntries(entries)
}

function releaseImageTargetStage(workflowText = workflow) {
  const raw = releaseImageActionInputs(workflowText).get('target')
  if (raw === undefined) return undefined
  const target = unquoteDockerfileValue(raw)
  assert.match(target, /^(?:[A-Za-z0-9_.-]+|\d+)$/,
    'release image build target must be a static Dockerfile stage name or index')
  return target
}

function dockerfileInstructions(source) {
  const instructions = []
  let pending = ''
  let startLine = 0

  for (const [index, physicalLine] of source.replace(/\r\n/g, '\n').split('\n').entries()) {
    const line = physicalLine.trim()
    if (line.startsWith('#') || (!pending && !line)) continue
    if (!pending) startLine = index + 1

    const continues = /\\$/.test(line)
    pending = pending + (pending ? ' ' : '') + (continues ? line.slice(0, -1).trimEnd() : line)
    if (continues) continue

    const match = /^([A-Z]+)(?:\s+([\s\S]*))?$/.exec(pending)
    assert.ok(match, 'unrecognized Dockerfile instruction at line ' + startLine + ': ' + pending)
    instructions.push({ name: match[1], args: match[2] ?? '', line: startLine })
    pending = ''
    startLine = 0
  }

  assert.equal(pending, '', 'Dockerfile ends with an unfinished continuation')
  return instructions
}

function expandDockerfileValue(value, variables) {
  let unresolved = false
  const expanded = value.replace(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g, (_match, braced, plain) => {
    const name = braced ?? plain
    if (!variables.has(name) || variables.get(name) === undefined) {
      unresolved = true
      return ''
    }
    return String(variables.get(name))
  })
  return unresolved ? undefined : expanded
}

function unquoteDockerfileValue(value) {
  return value.replace(/^(['"])(.*)\1$/, '$2')
}

function dockerfileStageGraph(source, buildArgs) {
  const stages = []
  const aliases = new Map()
  const globalArgs = new Map()
  const globalArgDeclarations = []
  let currentStage = null

  for (const instruction of dockerfileInstructions(source)) {
    if (instruction.name === 'FROM') {
      const tokens = instruction.args.match(/"(?:[^"]*)"|'(?:[^']*)'|[^\s]+/g) ?? []
      let tokenIndex = 0
      while (tokens[tokenIndex]?.startsWith('--')) {
        tokenIndex++
        if (!tokens[tokenIndex - 1].includes('=')) tokenIndex++
      }
      const image = tokens[tokenIndex]
      assert.ok(image, 'FROM at line ' + instruction.line + ' has no image')
      const asIndex = tokens.findIndex((token, index) => index > tokenIndex && token.toLowerCase() === 'as')
      const alias = asIndex === -1 ? null : tokens[asIndex + 1]
      const stage = {
        index: stages.length,
        name: alias ?? '#' + stages.length,
        alias,
        dependencies: new Set(),
        variables: new Map(),
        argDeclarations: [],
        environmentDeclarations: [],
        shellDeclarations: [],
        dynamicBase: /\$/.test(image),
        dynamicDependency: false,
        runs: [],
        onbuildTriggers: [],
      }
      const baseStage = aliases.get(image.toLowerCase())
      if (baseStage) {
        stage.dependencies.add(baseStage)
        for (const trigger of baseStage.onbuildTriggers) {
          stage.runs.push({
            line: trigger.line,
            // A triggered ONBUILD instruction can execute code or add stage
            // dependencies (including RUN mounts and COPY sources). Reject
            // the inherited trigger instead of partially emulating Docker.
            command: '$UNSUPPORTED_ONBUILD_TRIGGER_' + trigger.name,
            args: new Map(stage.variables),
          })
        }
      }
      if (alias) {
        assert.ok(!aliases.has(alias.toLowerCase()), 'Dockerfile stage alias ' + alias + ' is duplicated')
        aliases.set(alias.toLowerCase(), stage)
      }
      stages.push(stage)
      currentStage = stage
      continue
    }

    if (instruction.name === 'ARG') {
      const match = /^([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$/.exec(instruction.args.trim())
      assert.ok(match, 'invalid ARG at line ' + instruction.line + ': ' + instruction.args)
      const [, name, rawDefault] = match
      if (currentStage) {
        currentStage.argDeclarations.push({ name, rawDefault, line: instruction.line })
        const defaultValue = rawDefault === undefined ? undefined : expandDockerfileValue(unquoteDockerfileValue(rawDefault), currentStage.variables)
        const value = Object.hasOwn(buildArgs, name)
          ? String(buildArgs[name])
          : rawDefault !== undefined
            ? defaultValue
            : globalArgs.has(name) ? globalArgs.get(name) : dockerAutomaticArgs.has(name) ? undefined : ''
        currentStage.variables.set(name, value)
      } else {
        globalArgDeclarations.push({ name, rawDefault, line: instruction.line })
        const defaultValue = rawDefault === undefined ? undefined : expandDockerfileValue(unquoteDockerfileValue(rawDefault), globalArgs)
        const value = Object.hasOwn(buildArgs, name)
          ? String(buildArgs[name])
          : rawDefault !== undefined ? defaultValue : dockerAutomaticArgs.has(name) ? undefined : ''
        globalArgs.set(name, value)
      }
      continue
    }

    if (!currentStage) continue

    if (instruction.name === 'ONBUILD') {
      const trigger = /^([A-Z]+)(?:\s+([\s\S]*))?$/.exec(instruction.args.trim())
      assert.ok(trigger?.[2], 'invalid ONBUILD trigger at line ' + instruction.line + ': ' + instruction.args)
      assert.ok(!['FROM', 'ONBUILD'].includes(trigger[1]),
        'unsupported nested ONBUILD trigger at line ' + instruction.line + ': ' + instruction.args)
      currentStage.onbuildTriggers.push({ name: trigger[1], args: trigger[2], line: instruction.line })
      continue
    }

    if (instruction.name === 'ENV') {
      currentStage.environmentDeclarations.push({ args: instruction.args, line: instruction.line })
      const tokens = instruction.args.match(/"(?:[^"]*)"|'(?:[^']*)'|[^\s]+/g) ?? []
      const assignments = tokens.every((token) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(token))
      if (assignments) {
        for (const token of tokens) {
          const separator = token.indexOf('=')
          const name = token.slice(0, separator)
          const value = expandDockerfileValue(unquoteDockerfileValue(token.slice(separator + 1)), currentStage.variables)
          currentStage.variables.set(name, value)
        }
      } else if (tokens.length >= 2 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(tokens[0])) {
        const value = expandDockerfileValue(unquoteDockerfileValue(instruction.args.slice(tokens[0].length).trim()), currentStage.variables)
        currentStage.variables.set(tokens[0], value)
      } else {
        currentStage.variables.set('*UNRESOLVED_ENV*', undefined)
      }
      continue
    }

    if (instruction.name === 'SHELL') {
      currentStage.shellDeclarations.push({ args: instruction.args, line: instruction.line })
      continue
    }

    if (instruction.name === 'COPY') {
      const match = /(?:^|\s)--from(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s]+))/.exec(instruction.args)
      if (match) {
        const sourceStage = match[1] ?? match[2] ?? match[3]
        if (/\$/.test(sourceStage)) {
          currentStage.dynamicDependency = true
          continue
        }
        const dependency = /^\d+$/.test(sourceStage)
          ? stages[Number(sourceStage)]
          : aliases.get(sourceStage.toLowerCase())
        if (dependency) currentStage.dependencies.add(dependency)
      }
      continue
    }

    if (instruction.name === 'RUN') {
      for (const match of instruction.args.matchAll(/(?:^|\s)--mount(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s]+))/g)) {
        const mount = match[1] ?? match[2] ?? match[3]
        const from = /(?:^|,)from=([^,]+)/.exec(mount)?.[1]
        if (!from) continue
        if (/\$/.test(from)) {
          currentStage.dynamicDependency = true
          continue
        }
        const dependency = /^\d+$/.test(from) ? stages[Number(from)] : aliases.get(from.toLowerCase())
        if (dependency) currentStage.dependencies.add(dependency)
      }
      currentStage.runs.push({
        line: instruction.line,
        command: instruction.args,
        args: new Map(currentStage.variables),
      })
    }
  }

  assert.ok(stages.length > 0, 'Dockerfile has no build stages')
  return { stages, aliases, globalArgDeclarations }
}

const dockerAutomaticArgs = new Set([
  'BUILDPLATFORM', 'BUILDOS', 'BUILDARCH', 'BUILDVARIANT',
  'TARGETPLATFORM', 'TARGETOS', 'TARGETARCH', 'TARGETVARIANT',
])
const dockerfileSyntaxShape = /^# syntax=docker\/dockerfile:[0-9]+(?:\.[0-9]+)*@sha256:[0-9a-f]{64}$/

function releaseShellBranch(command, args) {
  const guard = /\bif\s+\[\s*["']?\$([A-Za-z_][A-Za-z0-9_]*)["']?\s*(=|==|!=)\s*(["']?)([^"'\s\]]+)\3\s*\]\s*;\s*then\b([\s\S]*?)(?:;\s*else\b([\s\S]*?))?;\s*fi\b/g
  let active = command
  for (let iteration = 0; iteration < 20; iteration++) {
    let matched = false
    let changed = false
    active = active.replace(guard, (whole, name, operator, _quote, expected, thenBranch, elseBranch = '') => {
      matched = true
      if (!args.has(name) || args.get(name) === undefined) return whole
      changed = true
      const equal = String(args.get(name)) === expected
      return (operator === '!=' ? !equal : equal) ? thenBranch : elseBranch
    })
    if (!matched || !changed) break
  }
  return active
}

function expandedRunCommand(command, args) {
  return command.replace(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g,
    (whole, braced, plain) => {
      const name = braced ?? plain
      return args.has(name) && args.get(name) !== undefined ? String(args.get(name)) : whole
    })
}

function normalizeApkPinVersions(command) {
  return command.replace(/\bapk add --no-cache\b([^\n]*?)(?=\s*&&|$)/, (_whole, packageArgs) =>
    'apk add --no-cache' + packageArgs.replace(/\b([a-z0-9._+-]+)=[0-9][0-9A-Za-z.+~-]*/g, '$1=<version>'))
}

// While Alpine lists different builds of a package per architecture, the
// runtime stage may pin it per target architecture in this one form, which
// the maintainer guide documents and scripts/check-apk-pins.sh reads. "$@"
// holds the pins that the case selected; the packages after it have one pin.
const architecturePinForm = /^case "\$\{TARGETARCH\}" in amd64\) set -- ([^;&|]+) ;; arm64\) set -- ([^;&|]+) ;; \*\) echo "no apk pins for \$\{TARGETARCH\}" >&2; exit 1 ;; esac && apk add --no-cache "\$@"((?: [^;&|\s]+)*)( && .*)?$/

function architecturePins(command) {
  const match = architecturePinForm.exec(command.replace(/[ \t]+/g, ' ').trim())
  if (!match) return null
  const [amd64, arm64, shared] = match.slice(1, 4).map((list) => list.split(' ').filter(Boolean))
  return { amd64, arm64, shared, rest: match[4] ?? '' }
}

// The reviewed apk add line that a RUN with pins per architecture stands for,
// so that the rest of the RUN and its packages are still compared with the
// reviewed form. Both architectures and the packages after "$@" must keep the
// order of that form, and together name each of its packages once.
function withOnePinPerPackage(command, reviewed) {
  const pins = architecturePins(command)
  const line = /^apk add --no-cache ([^;&|]+?)(?= &&|$)/.exec(reviewed)
  if (!pins || !line) return command
  const names = (list) => list.map((pin) => pin.split('=')[0])
  const selected = names(pins.amd64)
  const packages = names(line[1].split(' '))
  const sameNames = (left, right) => left.join(' ') === right.join(' ')
  if (!sameNames(selected, names(pins.arm64)) ||
      !sameNames(selected, packages.filter((name) => selected.includes(name))) ||
      !sameNames(names(pins.shared), packages.filter((name) => !selected.includes(name)))) return command
  return line[0] + pins.rest
}

const reviewedReleaseRunForms = new Map([
  ['frontend', [
    'if [ "$PREBUILT_FRONTEND" != "1" ]; then npm ci; fi',
    'if [ "$PREBUILT_FRONTEND" = "1" ]; then test -f ./prebuilt-dist/index.html || { echo "prebuilt frontend is missing index.html" >&2; exit 1; }; rm -rf ./internal/webui/dist && mkdir -p ./internal/webui/dist && cp -a ./prebuilt-dist/. ./internal/webui/dist/; else npm run build; fi',
  ]],
  ['naabu', [
    'apk add --no-cache ca-certificates=20260909-r0 git=2.54.0-r0',
    'git init . && git remote add origin https://github.com/projectdiscovery/naabu.git && git fetch --depth 1 origin ${NAABU_COMMIT} && git fetch --depth 1 origin refs/tags/${NAABU_VERSION}:refs/tags/${NAABU_VERSION} && test "$(git rev-parse ${NAABU_VERSION}^{commit})" = "${NAABU_COMMIT}" && git checkout --detach ${NAABU_COMMIT}',
    'go get golang.org/x/net@${NAABU_X_NET_VERSION} github.com/yuin/goldmark@${NAABU_GOLDMARK_VERSION} github.com/klauspost/compress@${NAABU_COMPRESS_VERSION} github.com/andybalholm/brotli@${NAABU_BROTLI_VERSION} && sh /usr/local/bin/verify-naabu-module-versions.sh "${NAABU_X_NET_VERSION}" "${NAABU_GOLDMARK_VERSION}" "${NAABU_COMPRESS_VERSION}" "${NAABU_BROTLI_VERSION}"',
    'case "${TARGETARCH}" in amd64) loader=/lib/ld-musl-x86_64.so.1 ;; arm64) loader=/lib/ld-musl-aarch64.so.1 ;; *) echo "no musl loader known for ${TARGETARCH}" >&2; exit 1 ;; esac && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -I ${loader}" -o /out/naabu ./cmd/naabu && printf \'%s\\n\' \'package main\' \'import ("debug/elf"; "fmt"; "os")\' \'func main() { f, err := elf.Open(os.Args[1]); if err != nil { panic(err) }; for _, p := range f.Progs { if p.Type == elf.PT_INTERP { b := make([]byte, p.Filesz); if _, err := p.ReadAt(b, 0); err != nil { panic(err) }; fmt.Print(string(b[:len(b)-1])) } } }\' >/tmp/interp.go && interp="$(go run /tmp/interp.go /out/naabu)" && if [ -n "${interp}" ] && [ "${interp}" != "${loader}" ]; then echo "naabu names ${interp}, not ${loader}" >&2; exit 1; fi',
  ]],
  ['build', [
    'apk add --no-cache ca-certificates=20260909-r0 git=2.54.0-r0',
    'go mod download',
    'rm -rf ./internal/webui/dist',
    'if [ "$PREBUILT_EDGEWATCH" = "1" ]; then test -f "/src/release-binaries/linux_${TARGETARCH}/edgewatch" && mkdir -p /out && install -m 0755 "/src/release-binaries/linux_${TARGETARCH}/edgewatch" /out/edgewatch; else CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/edgewatch ./cmd/edgewatch; fi',
  ]],
  ['final', [
    'apk add --no-cache busybox=1.37.0-r32 busybox-binsh=1.37.0-r32 ca-certificates=20261020-r0 gcompat=1.1.0-r4 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 nmap=7.99-r0 nmap-scripts=7.99-r0 ssl_client=1.37.0-r32 tzdata=2026f-r0 zlib=1.4-r0 && mkdir -p /etc/edgewatch /var/lib/edgewatch /run/secrets && chmod 0750 /etc/edgewatch /var/lib/edgewatch /run/secrets && addgroup -S -g 65532 edgewatch-scanner && adduser -S -D -H -u 65532 -G edgewatch-scanner -h /nonexistent -s /sbin/nologin edgewatch-scanner && addgroup -S -g 65531 edgewatch-notify && adduser -S -D -H -u 65531 -G edgewatch-notify -h /nonexistent -s /sbin/nologin edgewatch-notify',
  ]],
])

const reviewedStageArguments = new Map([
  ['frontend', new Map([
    ['PREBUILT_FRONTEND', { default: '0', value: /^(?:0|1)$/ }],
  ])],
  ['naabu', new Map([
    ['NAABU_VERSION', { default: /^v[0-9]+\.[0-9]+\.[0-9]+$/, value: /^v[0-9]+\.[0-9]+\.[0-9]+$/ }],
    ['NAABU_COMMIT', { default: /^[0-9a-f]{40}$/, value: /^[0-9a-f]{40}$/ }],
    ['NAABU_X_NET_VERSION', { default: /^v[0-9]+\.[0-9]+\.[0-9]+$/, value: /^v[0-9]+\.[0-9]+\.[0-9]+$/ }],
    ['NAABU_GOLDMARK_VERSION', { default: /^v[0-9]+\.[0-9]+\.[0-9]+$/, value: /^v[0-9]+\.[0-9]+\.[0-9]+$/ }],
    ['NAABU_COMPRESS_VERSION', { default: /^v[0-9]+\.[0-9]+\.[0-9]+$/, value: /^v[0-9]+\.[0-9]+\.[0-9]+$/ }],
    ['NAABU_BROTLI_VERSION', { default: /^v[0-9]+\.[0-9]+\.[0-9]+$/, value: /^v[0-9]+\.[0-9]+\.[0-9]+$/ }],
    ['TARGETOS', { automatic: true, value: /^linux$/ }],
    ['TARGETARCH', { automatic: true, value: /^(?:amd64|arm64)$/ }],
  ])],
  ['build', new Map([
    ['VERSION', { default: 'dev', value: /^(?:dev|v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/ }],
    ['PREBUILT_EDGEWATCH', { default: '0', value: /^(?:0|1)$/ }],
    ['TARGETOS', { automatic: true, value: /^linux$/ }],
    ['TARGETARCH', { automatic: true, value: /^(?:amd64|arm64)$/ }],
  ])],
])

function reviewedStageKey(stage, stages) {
  if (stage.alias) return stage.name
  return stage.index === stages.length - 1 ? 'final' : stage.name
}

function reviewedStageInputs(stage, stageKey, pinsPerArchitecture = false) {
  const expected = new Map(reviewedStageArguments.get(stageKey) ?? [])
  if (pinsPerArchitecture) expected.set('TARGETARCH', { automatic: true, value: /^(?:amd64|arm64)$/ })
  if (stage.argDeclarations.length !== expected.size) return false
  const seen = new Set()
  for (const declaration of stage.argDeclarations) {
    const policy = expected.get(declaration.name)
    if (!policy || seen.has(declaration.name)) return false
    seen.add(declaration.name)

    if (policy.automatic) {
      if (declaration.rawDefault !== undefined) return false
    } else {
      if (declaration.rawDefault === undefined) return false
      const defaultValue = unquoteDockerfileValue(declaration.rawDefault)
      const defaultIsValid = policy.default instanceof RegExp
        ? policy.default.test(defaultValue)
        : defaultValue === policy.default
      if (!defaultIsValid) return false
    }

    const resolvedValue = stage.variables.get(declaration.name)
    if (resolvedValue === undefined) {
      if (!policy.automatic) return false
      continue
    }
    if (!policy.value.test(String(resolvedValue))) return false
    if (stageKey === 'naabu') {
      const floors = {
        NAABU_X_NET_VERSION: [0, 64, 0],
        NAABU_GOLDMARK_VERSION: [1, 7, 17],
        NAABU_COMPRESS_VERSION: [1, 18, 7],
        NAABU_BROTLI_VERSION: [1, 2, 7],
      }
      const floor = floors[declaration.name]
      if (floor) {
        const actual = String(resolvedValue).slice(1).split('.').map(Number)
        const belowFloor = actual.some((part, index) => {
          for (let earlier = 0; earlier < index; earlier++) {
            if (actual[earlier] !== floor[earlier]) return actual[earlier] < floor[earlier]
          }
          return part < floor[index]
        })
        if (belowFloor) return false
      }
    }
  }
  return seen.size === expected.size
}

function releaseDockerfileRunViolations(source, buildArgs, targetName) {
  const { stages, aliases, globalArgDeclarations } = dockerfileStageGraph(source, buildArgs)
  const target = targetName === undefined
    ? stages.at(-1)
    : /^\d+$/.test(targetName)
      ? stages[Number(targetName)]
      : aliases.get(targetName.toLowerCase())
  assert.ok(target, 'Dockerfile target stage ' + (targetName ?? '(final)') + ' does not exist')

  const reachable = new Set()
  function visit(stage) {
    if (reachable.has(stage)) return
    reachable.add(stage)
    for (const dependency of stage.dependencies) visit(dependency)
  }
  visit(target)

  const violations = []
  const firstLine = source.replace(/\r\n/g, '\n').split('\n', 1)[0]?.trim()
  const parserDirectives = source.replace(/\r\n/g, '\n').split('\n')
    .map((line) => line.trim())
    .filter((line) => /^#\s*(?:syntax|escape|check)\s*=/i.test(line))
  if (!dockerfileSyntaxShape.test(firstLine ?? '') || parserDirectives.length !== 1 ||
      parserDirectives[0] !== firstLine) {
    violations.push({ stage: '#dockerfile', line: 1, command: 'unreviewed Dockerfile parser directive' })
  }
  try {
    assertApkPinsManaged(source)
  } catch (error) {
    violations.push({ stage: '#apk-pins', line: 0, command: error instanceof Error ? error.message : String(error) })
  }
  for (const declaration of globalArgDeclarations) {
    violations.push({ stage: 'global', line: declaration.line, command: 'ARG ' + declaration.name })
  }
  for (const stage of stages) {
    if (!reachable.has(stage)) continue
    const stageKey = reviewedStageKey(stage, stages)
    if (stage.dynamicBase || stage.dynamicDependency) {
      violations.push({ stage: stage.name, line: stage.runs[0]?.line ?? 0, command: 'dynamic stage or dependency reference' })
    }
    if (stage.environmentDeclarations.length > 0 || stage.shellDeclarations.length > 0) {
      for (const declaration of [...stage.environmentDeclarations, ...stage.shellDeclarations]) {
        violations.push({ stage: stage.name, line: declaration.line, command: declaration.args })
      }
    }
    // Only the runtime stage runs on the target architecture. Its ARG
    // TARGETARCH is allowed only for the pins per architecture.
    const pinsPerArchitecture = stageKey === 'final' && stage.runs.some((run) => architecturePins(run.command))
    if (!reviewedStageInputs(stage, stageKey, pinsPerArchitecture)) {
      violations.push({ stage: stage.name, line: stage.argDeclarations[0]?.line ?? 0, command: 'unreviewed ARG declarations or values' })
    }

    const expectedRuns = reviewedReleaseRunForms.get(stageKey) ?? []
    if (stage.runs.length !== expectedRuns.length) {
      violations.push({ stage: stage.name, line: stage.runs[0]?.line ?? 0, command: 'unreviewed reachable RUN count' })
    }
    for (let index = 0; index < Math.max(stage.runs.length, expectedRuns.length); index++) {
      const run = stage.runs[index]
      const expected = expectedRuns[index]
      const reviewable = run && pinsPerArchitecture && run.args.has('TARGETARCH')
        ? withOnePinPerPackage(run.command, expected ?? '')
        : run?.command
      if (!run || normalizeApkPinVersions(reviewable) !== normalizeApkPinVersions(expected ?? '')) {
        violations.push({ stage: stage.name, line: run?.line ?? 0, command: run?.command.trim() ?? 'missing reviewed RUN' })
        continue
      }

      // Only exact reviewed instruction forms reach this small branch evaluator.
      // Input values have already passed the stage-specific allowlists above.
      const active = releaseShellBranch(run.command, run.args)
      const expanded = expandedRunCommand(active, run.args)
      if (/\b(?:npm|npx)\b/.test(expanded)) {
        violations.push({ stage: stage.name, line: run.line, command: active.trim() })
      }
    }
  }
  return violations
}

// The pins of each apk add in a Dockerfile: the shared ones, which every
// architecture installs, and those that one target architecture installs.
function apkInstalls(source) {
  return dockerfileInstructions(source).filter(({ name }) => name === 'RUN').flatMap(({ args: command }) => {
    const pins = architecturePins(command)
    if (pins) return [pins]
    const packages = /^apk add --no-cache[ \t]+(.*)$/.exec(command)?.[1]
    if (packages === undefined) return []
    return [{ amd64: [], arm64: [], shared: packages.split(/[ \t]+&&[ \t]+/, 1)[0].trim().split(/[ \t]+/).filter(Boolean) }]
  })
}

function apkPackagePins(source) {
  return apkInstalls(source).flatMap(({ amd64, arm64, shared }) => [...amd64, ...arm64, ...shared])
}

// Every package pin that an image for one architecture installs in its
// runtime stage, which is the last apk add of the Dockerfile.
function runtimeApkPins(source, architecture) {
  const runtime = apkInstalls(source).at(-1)
  return [...runtime[architecture], ...runtime.shared]
}

function assertApkPinsManaged(source, config = renovate) {
  const pins = apkPackagePins(source)
  assert.ok(pins.length > 0, 'Dockerfile must have at least one apk add package')
  const repologyPins = renovateDependencies('Dockerfile', source, config)
    .filter((dependency) => dependency.datasource === 'repology')
    .map(({ depName, currentValue }) => `${depName}=${currentValue}`)
  for (const pin of pins) {
    assert.match(pin, /^[a-z0-9._+-]+=[0-9][0-9A-Za-z.+~-]*$/, `apk package ${pin} must be pinned to a version`)
    assert.ok(repologyPins.includes(pin), `Renovate must update the apk pin ${pin}`)
  }
  return pins
}

// The BusyBox packages of an image come from one build, on each architecture.
function assertBusyboxPinsTogether(source, config = renovate) {
  const busyboxPackages = ['busybox', 'busybox-binsh', 'ssl_client']
  for (const architecture of ['amd64', 'arm64']) {
    const pins = runtimeApkPins(source, architecture).map((pin) => pin.split('=')).filter(([name]) => busyboxPackages.includes(name))
    assert.deepEqual(pins.map(([name]) => name).sort(), busyboxPackages, `the ${architecture} image must pin every BusyBox package once`)
    assert.equal(new Set(pins.map(([, version]) => version)).size, 1, `BusyBox packages must use the same revision on ${architecture}`)
  }
  const updated = renovateDependencies('Dockerfile', source, config)
    .filter(({ datasource, depName }) => datasource === 'repology' && busyboxPackages.includes(depName))
  assert.ok(updated.length >= busyboxPackages.length && updated.every((pin) => renovateRuleSettings(pin, config).groupName === 'Alpine BusyBox packages'),
    'Renovate must update the BusyBox packages together')
}

function assertAlpineRepologyMatchesBases(source, config = renovate) {
  const images = [...source.matchAll(/^FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)/gm)].map((match) => match[1])
  assert.ok(images.length > 0, 'Dockerfile must have Alpine FROM images')
  const repologyManagers = config.customManagers.filter((manager) => manager.datasourceTemplate === 'repology')
  assert.equal(repologyManagers.length, 1, 'Renovate must have exactly one Alpine repology package manager')
  const repository = /^alpine_3_(\d+)\/\{\{\{depName\}\}\}$/.exec(repologyManagers[0].packageNameTemplate ?? '')
  assert.ok(repository, 'Renovate must track apk packages in an alpine_3_<minor> repository')
  const repologyMinor = repository[1]
  const minors = images.map((image) => {
    const withoutDigest = image.split('@', 1)[0]
    const colon = withoutDigest.lastIndexOf(':')
    const name = colon < 0 ? '' : withoutDigest.slice(0, colon).split('/').at(-1)
    const tag = colon < 0 ? '' : withoutDigest.slice(colon + 1)
    const builderMinor = /(?:^|-)alpine3\.(\d+)(?:\.\d+)?$/.exec(tag)?.[1]
    const runtimeMinor = name === 'alpine' ? /^3\.(\d+)(?:\.\d+)?$/.exec(tag)?.[1] : undefined
    const minor = builderMinor ?? runtimeMinor
    assert.equal(minor, repologyMinor, `Dockerfile FROM ${image} must match Renovate's alpine_3_${repologyMinor} package repository`)
    return minor
  })
  assert.equal(new Set(minors).size, 1, 'all Dockerfile FROM images must use the same Alpine minor')
}

function assertNaabuNoticeMatches(source, notice) {
  const version = dockerfileArgFrom(source, 'NAABU_VERSION')
  const commit = dockerfileArgFrom(source, 'NAABU_COMMIT')
  const noticeVersion = [...notice.matchAll(/^\* \*\*Naabu (v[0-9]+\.[0-9]+\.[0-9]+)\*\*/gm)]
  assert.equal(noticeVersion.length, 1, 'third-party license notice must name Naabu exactly once')
  assert.equal(noticeVersion[0][1], version, 'third-party notice release version must match Dockerfile NAABU_VERSION')
  const sourceTags = [...notice.matchAll(/github\.com\/projectdiscovery\/naabu\/tree\/(v[0-9]+\.[0-9]+\.[0-9]+)/g)]
  assert.equal(sourceTags.length, 1, 'third-party notice must link the Naabu source tag exactly once')
  assert.equal(sourceTags[0][1], version, 'third-party notice source tag must match Dockerfile NAABU_VERSION')
  const noticeCommits = [...notice.matchAll(/immutable commit\s+`([0-9a-f]{40})`/gi)]
  assert.equal(noticeCommits.length, 1, 'third-party notice must name the immutable commit exactly once')
  assert.equal(noticeCommits[0][1], commit, 'third-party notice commit must match Dockerfile NAABU_COMMIT')
}

function assertNaabuBehaviorsReviewed(source, behaviors) {
  const reviewed = [...behaviors.matchAll(/^# Reviewed for Naabu (v[0-9]+\.[0-9]+\.[0-9]+)$/gm)]
  assert.equal(reviewed.length, 1, `${naabuBehaviorsPath} must name the reviewed Naabu version exactly once`)
  assert.equal(reviewed[0][1], dockerfileArgFrom(source, 'NAABU_VERSION'),
    `check the Naabu behaviors in ${naabuBehaviorsPath} against the source of the Dockerfile's NAABU_VERSION, then name that version there`)
}

test('the Naabu behaviors that EdgeWatch relies on are reviewed for the bundled release', () => {
  assertNaabuBehaviorsReviewed(dockerfile, naabuBehaviors)
  const updated = dockerfile.replace(/^ARG NAABU_VERSION=\S+$/m, 'ARG NAABU_VERSION=v99.0.0')
  assert.notEqual(updated, dockerfile)
  assert.throws(() => assertNaabuBehaviorsReviewed(updated, naabuBehaviors), /scripts\/naabu-reviewed-behaviors\.txt against the source/,
    'an update that changes only the version must point to the list')
  assert.deepEqual([...naabuBehaviors.matchAll(/^(\d+)\. /gm)].map(([, number]) => Number(number)), [1, 2, 3, 4])
  // Other files refer to the list instead of naming a release themselves.
  for (const [path, text] of [['internal/scanner/naabu.go', scannerNaabuSource], ['internal/sandbox/sandbox.go', sandboxSource], ['scripts/verify-scanner-sandbox.sh', scannerSandboxVerifier]]) {
    assert.ok(text.includes(naabuBehaviorsPath), `${path} must refer to ${naabuBehaviorsPath}`)
  }
})

test('release images are staged under unique candidate tags', () => {
  const image = jobBlock('image')
  assert.deepEqual(needsOf(image), ['verify', 'ci-status'])
  assert.match(image, /CANDIDATE_IMAGE: ghcr\.io\/crypt0rr\/edgewatch:candidate-\$\{\{ github\.run_id \}\}-\$\{\{ github\.run_attempt \}\}/)
  assert.match(image, /push: true/)
  assert.match(image, /tags: \$\{\{ env\.CANDIDATE_IMAGE \}\}/)
  assert.doesNotMatch(image, /type=semver/)
  assert.doesNotMatch(image, /REGISTRY_IMAGE\}:/)
})

// A cache hit returns a stored layer instead of running the instruction, so
// an imported cache could put a layer that this release never built into the
// attested image (#1297). Every cache that a release could import is written
// outside the release run.
test('the published image is built from scratch without imported caches', () => {
  const image = jobBlock('image')
  const build = stepBlock(image, 'Build and push image')
  assert.match(image, /^ {4}permissions:\n {6}contents: read\n {6}actions: read\n {6}packages: write$/m)
  assert.match(build, /^ {10}push: true$/m)
  assert.match(build, /^ {10}no-cache: true$/m)
  assert.match(build, /^ {10}platforms: linux\/amd64,linux\/arm64$/m)
  assert.match(build, /build-args:\s*\|\n\s+VERSION=v0\.0\.0-ci\n\s+PREBUILT_FRONTEND=1\n\s+PREBUILT_EDGEWATCH=1/)
  assert.match(build, /^ {10}provenance: mode=max$/m)
  assert.doesNotMatch(image, /cache-from|cache-to|type=registry|type=gha/)
  assert.equal([...image.matchAll(/uses: docker\/build-push-action@/g)].length, 1, 'the image job builds only the image it pushes')
  for (const { file, text } of workflows) {
    assert.doesNotMatch(text, /type=registry|:buildcache\b|:releasecache\b/, `${file} must not read or write registry build caches`)
  }
  for (const { name, block } of jobsOf(ciWorkflow)) {
    assert.deepEqual(writeScopes(permissionsOf(block, 4) ?? {}), [], `CI job ${name} must not hold a write scope`)
  }
})

test('prebuilt Docker builds fail when frontend assets are missing', () => {
  const container = ciJobBlock('container')
  assert.match(stepBlock(container, 'Reject missing prebuilt frontend assets'), /test-prebuilt-frontend-fails-closed\.sh/)
  assert.match(prebuiltFrontendTest, /docker buildx build --no-cache --progress=plain --target frontend/)
  assert.match(prebuiltFrontendTest, /PREBUILT_FRONTEND=1/)
  assert.match(prebuiltFrontendTest, /prebuilt frontend is missing index\.html/)
})

test('historical Dockerfile fixture stays frozen and outside Renovate managers', async () => {
  const path = 'scripts/fixtures/release-image-1517-ae82e4f.txt'
  const fixture = await readRepositoryFile(path)
  assert.equal(createHash('sha256').update(fixture).digest('hex'),
    'cbbed365974168c0ab41ff48d9f8da6090a81cf901f864f2f6326e433d3cb847',
    'fixture must remain byte-for-byte equal to the Dockerfile from ae82e4f')
  assert.doesNotMatch(path.split('/').at(-1), /^Dockerfile/,
    'the fixture name must stay outside Renovate’s built-in Dockerfile manager match')
  assert.deepEqual(renovateDependencies(path, fixture), [],
    'Renovate custom managers must not match the historical Dockerfile fixture')
})

test('release image accepts only reviewed RUN forms on its reachable Dockerfile stage graph', async () => {
  const dockerfilePath = releaseImageDockerfilePath()
  assert.equal(releaseImageInput(workflow, 'file'), undefined,
    'the current image action intentionally uses its default Dockerfile path')
  const sourceDockerfile = await readRepositoryFile(dockerfilePath)
  const frontendBase = /^FROM --platform=\$BUILDPLATFORM (node:\S+) AS frontend$/m.exec(sourceDockerfile)
  assert.ok(frontendBase, 'the current frontend Node base image marker must exist')
  const frontendImage = frontendBase[1]
  const frontendImageTag = frontendImage.split('@', 1)[0]
  const replaceImageInput = (workflowText, input, replacement) => {
    const pattern = new RegExp(`^ {10}${input}:.*$`, 'm')
    assert.ok(pattern.test(workflowText), 'release image action input marker is missing: ' + input)
    return workflowText.replace(pattern, '          ' + input + ': ' + replacement)
  }
  const replaceImageBuildStep = (workflowText, replacement) => {
    const step = releaseImageBuildStep(workflowText)
    const start = workflowText.indexOf(step)
    assert.notEqual(start, -1, 'release image build step must be present before mutation')
    return workflowText.slice(0, start) + replacement(step) + workflowText.slice(start + step.length)
  }
  const staticUnsafeFile = workflow.replace(
    '          context: .\n',
    '          context: .\n          file: scripts/fixtures/release-image-1517-ae82e4f.txt\n',
  )
  assert.notEqual(staticUnsafeFile, workflow, 'static alternate Dockerfile mutation marker must exist')
  assert.throws(() => releaseImageDockerfilePath(staticUnsafeFile), /Dockerfile at the root/,
    'a static alternate Dockerfile with historical npm RUNs must fail closed')
  const quotedFile = workflow.replace(
    '          context: .\n',
    '          context: .\n          "file": scripts/fixtures/release-image-1517-ae82e4f.txt\n',
  )
  assert.throws(() => releaseImageDockerfilePath(quotedFile), /unsupported release image action input syntax/,
    'a quoted alternate file key must not be ignored')
  const dynamicFile = workflow.replace(
    '          context: .\n',
    '          context: .\n          file: ${{ inputs.dockerfile }}\n',
  )
  assert.throws(() => releaseImageDockerfilePath(dynamicFile), /Dockerfile at the root/,
    'a dynamic Dockerfile path must fail closed')
  assert.throws(() => releaseImageDockerfilePath(replaceImageInput(workflow, 'context', '${{ inputs.context }}')),
    /static repository root/, 'a dynamic Docker build context must fail closed')
  assert.throws(() => releaseImageDockerfilePath(replaceImageInput(workflow, 'context', 'scripts/fixtures')),
    /static repository root/, 'an alternate Docker build context must fail closed')
  assert.throws(() => releaseImageDockerfilePath(workflow.replace('          context: .', '          "context": .')),
    /unsupported release image action input syntax/, 'a quoted context key must not be ignored')
  assert.throws(() => releaseImageBuildArgs(workflow.replace('          build-args: |', '          "build-args": |')),
    /unsupported release image action input syntax/, 'a quoted build-args key must not be ignored')
  assert.throws(() => releaseImageActionInputs(replaceImageBuildStep(workflow,
    (step) => step.replace('        with:\n', '        "with":\n'))),
    /unsupported release image build step syntax/, 'a quoted step-level with key must not be ignored')
  assert.throws(() => releaseImageActionInputs(replaceImageBuildStep(workflow,
    (step) => step.replace('        with:\n', '        with:\n        with:\n'))),
  /duplicate with fields/, 'a duplicate step-level with key must fail closed')
  assert.throws(() => releaseImageActionInputs(workflow.replace(
    '        uses: docker/build-push-action@', '        "uses": docker/build-push-action@',
  )), /Build and push image must be the Docker image build action/,
  'a quoted step-level uses key must not be treated as a reviewed build action')
  assert.throws(() => releaseImageActionInputs(workflow.replace(
    '      - name: Build and push image', '      - "name": Build and push image',
  )), /exactly one Build and push image step/,
  'a quoted build step name must not be skipped while selecting the action inputs')
  assert.throws(() => releaseImageActionInputs(workflow.replace(
    '      - name: Build and push image', '      - name: Build image',
  )), /exactly one Build and push image step/,
  'renaming the build step must require updating the reviewed selector')
  assert.throws(() => releaseImageActionInputs(workflow.replace(
    '      - name: Build and push image\n',
    '      - { name: Hidden build, uses: docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc, with: {context: ., file: scripts/fixtures/release-image-1517-ae82e4f.txt} }\n      - name: Build and push image\n',
  )), /exactly one Docker image build action/,
  'a flow-style second image build must not be skipped by the reviewed step selector')
  for (const [name, unsupported] of [
    ['flow-style with block', replaceImageBuildStep(workflow, (step) => step.replace('        with:\n', '        with: {context: ., push: true}\n'))],
    ['YAML anchor', replaceImageInput(workflow, 'context', '&root .')],
    ['YAML merge key', workflow.replace('          context: .\n', '          <<: *shared\n          context: .\n')],
    ['multiline input key', workflow.replace('          context: .\n', '          con\n          text: .\n')],
    ['unexpected indentation', workflow.replace('          context: .\n', '           context: .\n')],
    ['duplicate context key', workflow.replace('          context: .\n', '          context: .\n          context: .\n')],
  ]) {
    assert.notEqual(unsupported, workflow, name + ' mutation marker must exist')
    assert.throws(() => releaseImageActionInputs(unsupported), /with block|with field|unsupported|unreviewed|duplicate|anchors|aliases/,
      name + ' must fail closed rather than be skipped by the input parser')
  }
  assert.throws(() => releaseImageDockerfilePath(workflow.replace(
    '          context: .\n',
    '          context: .\n          dockerfile-inline: |\n            FROM node:24\n',
  )), /inline Dockerfile input/, 'unexpected inline Dockerfile input must fail closed')
  const explicitRootDockerfile = workflow.replace(
    '          context: .\n',
    '          context: .\n          file: Dockerfile\n',
  )
  assert.equal(releaseImageDockerfilePath(explicitRootDockerfile), 'Dockerfile',
    'an explicit root Dockerfile must resolve to the same reviewed source')
  const buildArgs = releaseImageBuildArgs()
  const targetStage = releaseImageTargetStage()
  assert.equal(targetStage, undefined, 'the image build must use Dockerfile default target when the build action omits target')
  const runViolations = (source, args = buildArgs, target = targetStage) => releaseDockerfileRunViolations(source, args, target)
  assert.deepEqual(runViolations(sourceDockerfile), [], 'the release image must not execute npm or npx')
  assert.match(buildArgs.VERSION, /^v?0\.0\.0-ci$/, 'the current snapshot release version must remain an allowed value')
  for (const TARGETARCH of ['amd64', 'arm64']) {
    assert.deepEqual(
      runViolations(sourceDockerfile, { ...buildArgs, TARGETOS: 'linux', TARGETARCH }),
      [],
      'current automatic platform values must remain allowed for linux/' + TARGETARCH,
    )
  }
  assert.ok(runViolations(sourceDockerfile, { ...buildArgs, TARGETOS: 'windows', TARGETARCH: 'amd64' }).length > 0,
    'unsupported automatic operating systems must fail closed')
  assert.ok(runViolations(sourceDockerfile.replace(/^# syntax=.*\n/, '')).length > 0,
    'removing the reviewed Dockerfile syntax directive must fail closed')
  assert.ok(runViolations(sourceDockerfile.replace(/^# syntax=.*$/m, '# escape=`')).length > 0,
    'changing the Dockerfile escape directive must fail closed')
  const syntaxDigestBump = sourceDockerfile.replace(/^(# syntax=docker\/dockerfile:[^@]+@sha256:)[0-9a-f]{64}$/m, (_whole, prefix) => prefix + 'a'.repeat(64))
  assert.notEqual(syntaxDigestBump, sourceDockerfile, 'syntax digest fixture must update the current directive')
  assert.deepEqual(runViolations(syntaxDigestBump), [], 'a valid Renovate syntax digest update must remain accepted')
  const baseDigestBump = sourceDockerfile.replace(/^(FROM\s+(?:--platform=\S+\s+)?[^\s@]+@sha256:)[0-9a-f]{64}/gm, (_whole, prefix) => prefix + 'b'.repeat(64))
  assert.notEqual(baseDigestBump, sourceDockerfile, 'base image digest fixture must update current FROM directives')
  assert.deepEqual(runViolations(baseDigestBump), [], 'valid Renovate base image digest updates must remain accepted')
  // Read the current pin so that Renovate's tzdata updates keep this fixture valid.
  const tzdataPin = /\btzdata=[^\s\\]+/.exec(sourceDockerfile)?.[0]
  assert.ok(tzdataPin, 'apk pin fixture must find the current tzdata pin')
  const apkVersionBump = sourceDockerfile.replace(tzdataPin, 'tzdata=2099a-r0')
  assert.notEqual(apkVersionBump, sourceDockerfile, 'apk pin fixture must update the current tzdata version')
  assert.deepEqual(runViolations(apkVersionBump), [], 'a Renovate-managed apk package version update must remain accepted')
  const unpinnedApk = sourceDockerfile.replace(tzdataPin, 'tzdata')
  assert.ok(runViolations(unpinnedApk).some((run) => run.stage === '#apk-pins'), 'an unpinned apk package must fail with a pin-specific finding')
  const defaultArgs = { ...buildArgs }
  delete defaultArgs.PREBUILT_FRONTEND
  assert.ok(
    runViolations(sourceDockerfile, defaultArgs).some((run) => run.stage === 'frontend'),
    'the frontend stage ARG default must select the local npm path when no release build arg is supplied',
  )

  const oldDockerfile = await readRepositoryFile('scripts/fixtures/release-image-1517-ae82e4f.txt')
  assert.ok(runViolations(oldDockerfile).length > 0, 'the historical Dockerfile must be rejected')

  function replaceOnce(source, marker, replacement, name) {
    assert.ok(source.includes(marker), name + ' mutation marker is missing')
    return source.replace(marker, replacement)
  }

  const npmInstall = 'RUN if [ "$PREBUILT_FRONTEND" != "1" ]; then npm ci; fi'
  const m1 = replaceOnce(
    sourceDockerfile,
    'COPY scripts/check-node-runtime.mjs ./scripts/check-node-runtime.mjs',
    'COPY scripts/check-node-runtime.mjs ./scripts/check-node-runtime.mjs\nRUN npx --yes license-checker-rseidelsohn --summary',
    'M1',
  )
  assert.ok(runViolations(m1).some((run) => run.stage === 'frontend'), 'M1 must be rejected in the reached frontend stage')

  const buildStage = sourceDockerfile.split(/\r?\n/).find((line) => /^FROM\s+.*\sAS\s+build$/i.test(line))
  assert.ok(buildStage, 'the build stage FROM line must exist')
  const auditStage = [
    `FROM --platform=$BUILDPLATFORM ${frontendImage} AS frontend-audit`,
    'WORKDIR /src',
    'COPY package.json package-lock.json ./',
    'RUN npm ci --no-audit && npm ls --all > /deps.txt',
    '',
  ].join('\n')
  let m2 = replaceOnce(sourceDockerfile, buildStage, auditStage + buildStage, 'M2')
  const frontendArtifactCopy = 'COPY --from=frontend /src/internal/webui/dist ./internal/webui/dist'
  m2 = replaceOnce(m2, frontendArtifactCopy, frontendArtifactCopy + '\nCOPY --from=frontend-audit /deps.txt ./release-dependencies.txt', 'M2 copy')
  const m2Runs = runViolations(m2)
  assert.ok(m2Runs.some((run) => run.stage === 'frontend-audit'), 'M2 must be rejected through its COPY --from dependency')
  let m2Mount = replaceOnce(sourceDockerfile, buildStage, auditStage + buildStage, 'M2 mount')
  const mountRun = 'RUN --mount=type=bind,from=frontend-audit,source=/deps.txt,target=/deps.txt,ro true'
  m2Mount = replaceOnce(m2Mount, frontendArtifactCopy, mountRun + '\n' + frontendArtifactCopy, 'M2 mount dependency')
  assert.ok(
    runViolations(m2Mount).some((run) => run.stage === 'frontend-audit'),
    'a RUN --mount=from dependency must also reach its source stage',
  )
  const m2IndexCopy = replaceOnce(
    m2,
    'COPY --from=frontend-audit /deps.txt ./release-dependencies.txt',
    'COPY --from=2 /deps.txt ./release-dependencies.txt',
    'M2 numeric stage reference',
  )
  assert.ok(
    runViolations(m2IndexCopy).some((run) => run.stage === 'frontend-audit'),
    'numeric COPY --from references must reach their source stage',
  )

  const m3 = replaceOnce(
    sourceDockerfile,
    '      test -f ./prebuilt-dist/index.html',
    '      npm ci --ignore-scripts && npm run lint; test -f ./prebuilt-dist/index.html',
    'M3',
  )
  assert.ok(runViolations(m3).length > 0, 'M3 must be rejected inside the active prebuilt branch')

  const unresolvedGuard = replaceOnce(
    sourceDockerfile,
    'ARG PREBUILT_FRONTEND=0',
    'ARG PREBUILT_FRONTEND=0\nRUN if [ "$UNKNOWN_RELEASE_FLAG" = "1" ]; then npm ci; fi',
    'unresolved argument guard',
  )
  assert.ok(
    runViolations(unresolvedGuard).length > 0,
    'a new conditional RUN must fail because its complete form is not reviewed',
  )
  const environmentOverride = replaceOnce(
    sourceDockerfile,
    'ARG PREBUILT_FRONTEND=0',
    'ARG PREBUILT_FRONTEND=0\nENV PREBUILT_FRONTEND=0',
    'ENV override',
  )
  assert.ok(
    runViolations(environmentOverride).some((run) => run.stage === 'frontend'),
    'an ENV declaration in a reached stage must fail closed',
  )

  for (const [name, instruction] of [
    ['PATH override', 'ENV PATH=/tmp'],
    ['BASH_ENV override', 'ENV BASH_ENV=/tmp/setup.sh'],
    ['custom shell', 'SHELL ["/bin/bash", "-c"]'],
    ['command alias ARG', 'ARG PM=npm'],
  ]) {
    const changedContext = replaceOnce(sourceDockerfile, 'WORKDIR /src', 'WORKDIR /src\n' + instruction, name)
    assert.ok(runViolations(changedContext).some((run) => run.stage === 'frontend'),
      name + ' must require explicit policy review in a reached stage')
  }

  const m4 = replaceOnce(
    sourceDockerfile,
    npmInstall + '\n',
    npmInstall + '\nRUN npm ci --no-audit\n',
    'M4',
  )
  assert.ok(runViolations(m4).length > 0, 'M4 must be rejected as an additional frontend RUN')
  const duplicatedRun = replaceOnce(sourceDockerfile, npmInstall + '\n', npmInstall + '\n' + npmInstall + '\n', 'duplicate reviewed RUN')
  assert.ok(runViolations(duplicatedRun).length > 0,
    'an extra copy of an otherwise reviewed RUN must fail closed')

  const finalStage = sourceDockerfile.match(/^FROM\s+[^\n]+$/gm)?.at(-1)
  assert.ok(finalStage, 'the final FROM line must exist')
  const unreachableNpmStage = [
    `FROM --platform=$BUILDPLATFORM ${frontendImage} AS unused-audit`,
    'RUN npm ci --no-audit',
    '',
  ].join('\n')
  const unusedStage = replaceOnce(sourceDockerfile, finalStage, unreachableNpmStage + finalStage, 'unreachable npm stage')
  assert.deepEqual(runViolations(unusedStage), [], 'unreachable stages must not affect the release target')

  const fromDependency = [
    `FROM ${frontendImageTag} AS npm-source`,
    'RUN npm ci --no-audit',
    'FROM npm-source AS inherited',
    'RUN true',
    'FROM alpine:3.24.2 AS final',
    'COPY --from=inherited /src /src',
  ].join('\n')
  assert.ok(
    runViolations(fromDependency).some((run) => run.stage === 'npm-source'),
    'FROM references to earlier stages must reach their source stage',
  )

  const argAlias = replaceOnce(
    sourceDockerfile,
    'ARG PREBUILT_FRONTEND=0',
    'ARG PREBUILT_FRONTEND=0\nARG PM=npm\nRUN $PM ci --no-audit',
    'ARG command alias',
  )
  assert.ok(runViolations(argAlias).some((run) => run.stage === 'frontend'), 'an ARG command alias for npm must be rejected')
  const envAlias = replaceOnce(
    sourceDockerfile,
    'ARG PREBUILT_FRONTEND=0',
    'ARG PREBUILT_FRONTEND=0\nENV PM=npx\nRUN "$PM" --yes license-checker-rseidelsohn',
    'ENV command alias',
  )
  assert.ok(runViolations(envAlias).some((run) => run.stage === 'frontend'), 'an ENV command alias for npx must be rejected')
  const opaqueSetupCopy = 'COPY scripts/fixtures/release-opaque-npm-setup.sh /var/tmp/setup.sh'
  const opaqueRunMutation = (command, name) => replaceOnce(
    sourceDockerfile,
    'WORKDIR /src',
    'WORKDIR /src\n' + opaqueSetupCopy + '\nRUN ' + command,
    name,
  )
  const wrapperCases = [
    ['reviewer find wrapper', 'find /var/tmp -maxdepth 1 -exec sh /var/tmp/setup.sh {} +'],
    ["xargs script wrapper", "printf '%s\\n' /var/tmp/setup.sh | xargs sh"],
    ['Python system wrapper', "python3 -c 'import os; os.system(\"npm ci\")'"],
    ['awk system wrapper', "awk 'BEGIN { system(\"npm ci\") }'"],
    ['direct script execution', '/var/tmp/setup.sh'],
  ]
  for (const [name, command] of wrapperCases) {
    assert.ok(runViolations(opaqueRunMutation(command, name)).length > 0,
      name + ' must fail because no complete RUN form was reviewed')
  }
  assert.ok(runViolations(opaqueRunMutation('echo harmless', 'unknown harmless RUN')).length > 0,
    'an unknown RUN form must fail even when its text contains no npm or npx')

  const unsafeNaabuVersion = replaceOnce(
    sourceDockerfile,
    `ARG NAABU_VERSION=${dockerfileArg('NAABU_VERSION')}`,
    'ARG NAABU_VERSION=$(npm ci)',
    'Naabu version validation',
  )
  assert.ok(runViolations(unsafeNaabuVersion).some((run) => run.stage === 'naabu'),
    'an unchecked version value must not enter an approved command form')
  const unsafeNaabuXNetVersion = replaceOnce(
    sourceDockerfile,
    `ARG NAABU_X_NET_VERSION=${dockerfileArg('NAABU_X_NET_VERSION')}`,
    'ARG NAABU_X_NET_VERSION=$(npm ci)',
    'Naabu x/net version validation',
  )
  assert.ok(runViolations(unsafeNaabuXNetVersion).some((run) => run.stage === 'naabu'),
    'an unchecked x/net version must not enter an approved command form')
  for (const [name, value, floor] of [
    ['NAABU_GOLDMARK_VERSION', dockerfileArg('NAABU_GOLDMARK_VERSION'), 'v1.7.16'],
    ['NAABU_COMPRESS_VERSION', dockerfileArg('NAABU_COMPRESS_VERSION'), 'v1.18.6'],
    ['NAABU_BROTLI_VERSION', dockerfileArg('NAABU_BROTLI_VERSION'), 'v1.2.6'],
  ]) {
    const unsafeVersion = replaceOnce(sourceDockerfile, `ARG ${name}=${value}`, `ARG ${name}=$(npm ci)`, `${name} validation`)
    assert.ok(runViolations(unsafeVersion).some((run) => run.stage === 'naabu'), `${name} must reject shell-derived values`)
    assert.ok(runViolations(sourceDockerfile, { ...buildArgs, [name]: floor }).some((run) => run.stage === 'naabu'),
      `${name} must stay at or above its fixed advisory version`)
  }
  assert.ok(runViolations(sourceDockerfile, { ...buildArgs, NAABU_X_NET_VERSION: 'v0.63.9' }).some((run) => run.stage === 'naabu'),
    'the effective Naabu x/net build argument must stay at or above the vulnerability fix floor')
  assert.ok(runViolations(sourceDockerfile, { ...buildArgs, VERSION: '$(npm ci)' }).some((run) => run.stage === 'build'),
    'an unchecked release version build argument must fail closed')
  assert.ok(runViolations(sourceDockerfile, { ...buildArgs, TARGETARCH: '$(npm ci)' }).some((run) => run.stage === 'naabu'),
    'an unchecked automatic architecture value must fail closed')

  const dynamicBase = replaceOnce(
    sourceDockerfile,
    frontendBase[0],
    'FROM --platform=$BUILDPLATFORM $NODE_IMAGE AS frontend',
    'dynamic base image',
  )
  assert.ok(runViolations(dynamicBase).some((run) => run.stage === 'frontend'),
    'a dynamic base image must fail closed in a reachable stage')

  const onbuildNpm = [
    'FROM node:24.21.0-alpine3.24 AS npm-source',
    'ONBUILD RUN npm ci --no-audit',
    'FROM npm-source AS inherited',
    'RUN true',
    'FROM alpine:3.24.2 AS final',
    'COPY --from=inherited /out /out',
  ].join('\n')
  assert.ok(runViolations(onbuildNpm).some((run) => run.stage === 'inherited'),
    'an inherited ONBUILD RUN trigger must fail closed in the derived reachable stage')

  const onbuildMountDependency = [
    'FROM node:24.21.0-alpine3.24 AS npm-audit',
    'RUN npm ci --no-audit',
    'FROM alpine:3.24.2 AS trigger-source',
    'ONBUILD RUN --mount=type=bind,from=npm-audit,source=/deps,target=/deps,ro true',
    'FROM trigger-source AS inherited',
    'RUN true',
    'FROM alpine:3.24.2 AS final',
    'COPY --from=inherited /out /out',
  ].join('\n')
  assert.ok(runViolations(onbuildMountDependency).some((run) => run.stage === 'inherited'),
    'an inherited ONBUILD RUN mount trigger must fail closed without omitting its hidden source edge')

  const onbuildCopyDependency = [
    'FROM node:24.21.0-alpine3.24 AS npm-audit',
    'RUN npm ci --no-audit',
    'FROM alpine:3.24.2 AS trigger-source',
    'ONBUILD COPY --from=npm-audit /deps /deps',
    'FROM trigger-source AS inherited',
    'RUN true',
    'FROM alpine:3.24.2 AS final',
    'COPY --from=inherited /out /out',
  ].join('\n')
  assert.ok(runViolations(onbuildCopyDependency).some((run) => run.stage === 'inherited'),
    'an inherited ONBUILD COPY trigger must fail closed without omitting its hidden source edge')

  const dormantOnbuild = replaceOnce(
    sourceDockerfile,
    'ENTRYPOINT ["edgewatch"]',
    'ONBUILD RUN npm ci --no-audit\nENTRYPOINT ["edgewatch"]',
    'dormant ONBUILD trigger',
  )
  assert.deepEqual(runViolations(dormantOnbuild), [],
    'an ONBUILD trigger that no later FROM consumes is dormant and does not execute in this build')

  const unrelatedTarget = workflow.replace(
    '          images: ${{ env.REGISTRY_IMAGE }}',
    '          images: ${{ env.REGISTRY_IMAGE }}\n          target: release-audit-target',
  )
  assert.notEqual(unrelatedTarget, workflow, 'unrelated target mutation marker must exist')
  assert.equal(releaseImageTargetStage(unrelatedTarget), undefined,
    'target inputs on other actions must not select a Dockerfile stage')
  const unrelatedDockerfile = workflow.replace(
    '          images: ${{ env.REGISTRY_IMAGE }}',
    '          images: ${{ env.REGISTRY_IMAGE }}\n          file: scripts/fixtures/release-image-1517-ae82e4f.txt',
  )
  assert.notEqual(unrelatedDockerfile, workflow, 'unrelated Dockerfile input mutation marker must exist')
  assert.equal(releaseImageDockerfilePath(unrelatedDockerfile), 'Dockerfile',
    'Dockerfile inputs on other workflow actions must not select the analyzed source')

  const targetNpmStage = [
    'FROM --platform=$BUILDPLATFORM node:24.21.0-alpine3.24 AS release-audit-target',
    'RUN npm ci --no-audit',
    '',
  ].join('\n')
  const targetedDockerfile = replaceOnce(sourceDockerfile, finalStage, targetNpmStage + finalStage, 'release target mutation stage')
  const targetedWorkflow = workflow.replace(
    '          context: .\n          push: true',
    '          context: .\n          target: release-audit-target\n          push: true',
  )
  assert.notEqual(targetedWorkflow, workflow, 'image build target mutation marker must exist')
  assert.equal(releaseImageTargetStage(targetedWorkflow), 'release-audit-target')
  const quotedTargetWorkflow = targetedWorkflow.replace(
    '          target: release-audit-target',
    '          "target": release-audit-target',
  )
  assert.throws(() => releaseImageTargetStage(quotedTargetWorkflow), /unsupported release image action input syntax/,
    'a quoted target key must not be ignored while selecting the analyzed Dockerfile stage')
  assert.ok(runViolations(targetedDockerfile, buildArgs, releaseImageTargetStage(targetedWorkflow))
    .some((run) => run.stage === 'release-audit-target'),
  'the graph root must follow target from the exact image build action')
  const dynamicTargetWorkflow = targetedWorkflow.replace(
    'target: release-audit-target',
    'target: ${{ inputs.image_target }}',
  )
  assert.throws(() => releaseImageTargetStage(dynamicTargetWorkflow), /static Dockerfile stage name or index/,
    'an unresolved workflow target must fail closed')
})

test('release manifests bind archive members to extracted and image executables', () => {
  const verify = jobBlock('verify')
  const prepare = stepBlock(verify, 'Prepare binaries for the container build')
  const manifest = stepBlock(verify, 'Generate release manifest')
  const candidate = stepBlock(verify, 'Verify candidate artifacts')
  assert.match(prepare, /prepare-release-binaries\.sh/)
  assert.ok(verify.indexOf(prepare) < verify.indexOf(manifest))
  assert.ok(verify.indexOf(manifest) < verify.indexOf(candidate))
  assert.match(candidate, /verify-release-artifacts\.sh .*release-binaries$/)
  assert.match(binaryImageScript, /docker cp .*\/usr\/local\/bin\/edgewatch/)
  assert.match(binaryImageScript, /image EdgeWatch binary does not match the linux\/\$arch release archive digest/)

  const smoke = jobBlock('smoke')
  const archiveVerify = stepBlock(smoke, 'Verify release archive versions')
  assert.match(archiveVerify, /verify-release-artifacts\.sh .* -\n/)
  assert.match(archiveVerify, /VERIFIED_RELEASE_MANIFEST=\$archive_dir\/release-manifest\.json/)
  const amd64Image = stepBlock(smoke, 'Verify AMD64 image binary matches the release archive')
  assert.match(amd64Image, /verify-release-image-binary\.sh "\$IMAGE" "\$VERIFIED_RELEASE_MANIFEST" amd64 linux\/amd64/)
  assert.doesNotMatch(amd64Image, /gh release download/)
  assert.equal((smoke.match(/gh release download[^\n]*release-manifest\.json/g) ?? []).length, 1,
    'AMD64 image verification must reuse the manifest whose archive bindings were verified')

  const arm = jobBlock('smoke-arm64')
  const armCandidate = stepBlock(arm, 'Verify downloaded candidate')
  assert.match(armCandidate, /verify-release-artifacts\.sh .*release-binaries$/)
  const armImage = stepBlock(arm, 'Verify ARM64 image binary matches the release archive')
  assert.match(armImage, /verify-release-image-binary\.sh .* arm64 linux\/arm64/)
})

test('the Naabu build verifies the selected fixed versions of its vulnerable modules', async (t) => {
  assert.match(dockerfile, /COPY scripts\/verify-naabu-module-versions\.sh \/usr\/local\/bin\/verify-naabu-module-versions\.sh/)
  assert.match(dockerfile, /NAABU_GOLDMARK_VERSION/)
  assert.match(dockerfile, /NAABU_COMPRESS_VERSION/)
  assert.match(dockerfile, /NAABU_BROTLI_VERSION/)
  assert.match(naabuModuleVersionsVerifier, /go list -m -f '\{\{\.Version\}\}'/)
  for (const module of ['golang.org/x/net', 'github.com/yuin/goldmark', 'github.com/klauspost/compress', 'github.com/andybalholm/brotli']) {
    assert.ok(naabuModuleVersionsVerifier.includes(module), `the module-version guard checks ${module}`)
  }

  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-naabu-module-versions-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const fakeBin = join(directory, 'bin')
  await mkdir(fakeBin)
  const fakeGo = join(fakeBin, 'go')
  await writeFile(fakeGo, `#!/bin/sh
case "$5" in
  golang.org/x/net) printf '%s\\n' "\${FAKE_X_NET_VERSION:-v0.62.0}" ;;
  github.com/yuin/goldmark) printf '%s\\n' "\${FAKE_GOLDMARK_VERSION:-v1.7.17}" ;;
  github.com/klauspost/compress) printf '%s\\n' "\${FAKE_COMPRESS_VERSION:-v1.18.7}" ;;
  github.com/andybalholm/brotli) printf '%s\\n' "\${FAKE_BROTLI_VERSION:-v1.2.7}" ;;
  *) exit 2 ;;
esac
`)
  await chmod(fakeGo, 0o755)
  const verifierPath = resolve(repositoryRoot, 'scripts/verify-naabu-module-versions.sh')
  const runVerifier = (versions = {}) => spawnSync('sh', [verifierPath, 'v0.62.0', 'v1.7.17', 'v1.18.7', 'v1.2.7'], {
    cwd: directory,
    env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}`, ...versions },
    encoding: 'utf8',
  })

  const matching = runVerifier()
  assert.equal(matching.status, 0, matching.stderr || matching.stdout)
  const mismatched = runVerifier({ FAKE_COMPRESS_VERSION: 'v1.18.6' })
  assert.notEqual(mismatched.status, 0)
  assert.match(mismatched.stderr, /Go selected github\.com\/klauspost\/compress v1\.18\.6, expected v1\.18\.7/)
  const staleBrotli = runVerifier({ FAKE_BROTLI_VERSION: 'v1.2.0' })
  assert.notEqual(staleBrotli.status, 0)
  assert.match(staleBrotli.stderr, /Go selected github\.com\/andybalholm\/brotli v1\.2\.0, expected v1\.2\.7/)
  const missingBrotli = spawnSync('sh', [verifierPath, 'v0.62.0', 'v1.7.17', 'v1.18.7'], {
    cwd: directory,
    env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}` },
    encoding: 'utf8',
  })
  assert.notEqual(missingBrotli.status, 0, 'the module-version guard requires the brotli version')
})

// The verify job builds the release binaries and the frontend that the image
// embeds, so no release job restores an Actions cache either.
test('no release job restores an Actions cache', () => {
  assert.doesNotMatch(workflow, /uses: actions\/cache@/)
  let setups = 0
  for (const { name, block } of jobsOf(workflow)) {
    for (const step of stepsOf(block)) {
      if (/uses: actions\/setup-go@/.test(step)) {
        setups++
        assert.match(step, /^ {10}cache: false$/m, `${name}: setup-go caches unless cache is false`)
      }
      if (/uses: actions\/setup-node@/.test(step)) {
        setups++
        assert.doesNotMatch(step, /^ {10}cache:/m, `${name}: setup-node must not restore an npm cache`)
        assert.match(step, /^ {10}package-manager-cache: false$/m, `${name}: setup-node must not cache automatically`)
      }
    }
  }
  assert.ok(setups >= 4, 'expected the release jobs to set up Go and Node')
})

test('release verification keeps schema, scanner, build, and race gates current', () => {
  const verify = jobBlock('verify')
  assert.match(verify, /Runs the complete race-enabled Go suite/)
  assert.match(verify, /^ {4}timeout-minutes: 60$/m, 'release verification needs room beyond the Go suite timeout')
  assert.doesNotMatch(verify, /see the CI test job for its budget/)
  assert.match(stepBlock(verify, 'Verify schema documentation'), /\.\/scripts\/check-schema-docs\.sh/)
  assert.match(stepBlock(verify, 'Verify pinned Naabu release'), /\.\/scripts\/verify-naabu-pin\.sh/)
  assert.match(stepBlock(verify, 'Build'), /go build -trimpath \.\/cmd\/edgewatch/)
  assert.match(stepBlock(verify, 'Test'), /go test -race -timeout=40m -coverprofile=coverage\.out \.\/\.\.\./)
})

test('every Node runtime pin matches the frontend image and Renovate groups them together', () => {
  const nodeVersion = /^FROM --platform=\$BUILDPLATFORM node:([0-9]+\.[0-9]+\.[0-9]+)-alpine/m.exec(dockerfile)?.[1]
  const releaseNodeVersion = /^  NODE_VERSION: ([0-9]+\.[0-9]+\.[0-9]+)$/m.exec(workflow)?.[1]
  assert.ok(nodeVersion, 'Dockerfile must declare the frontend Node version')
  assert.ok(releaseNodeVersion, 'release workflow must declare its Node version')
  assert.equal(releaseNodeVersion, nodeVersion, 'release builds must use the Node version in the frontend image')

  assert.match(nodeVersionFile, /^[0-9]+\.[0-9]+\.[0-9]+\r?\n?$/, '.node-version must contain one exact Node release')
  assert.equal(nodeVersionFile.trim(), nodeVersion, '.node-version must match the frontend image')
  assert.equal(packageJson.engines.node, '>=24.16.0 <25', 'the supported Node compatibility floor must remain Node 24.16.0')
  assert.deepEqual([...developmentGuide.matchAll(/\bpinned to ([0-9]+\.[0-9]+\.[0-9]+)/g)].map((match) => match[1]), [nodeVersion],
    'the development guide must name the exact runtime patch')

  // Every Node pin that Renovate extracts, named as its manager names it.
  // Renovate's built-in github-actions manager owns each literal setup-node
  // node-version input and looks it up as the GitHub releases of
  // actions/node-versions under the dependency name node; it skips
  // ${{ env.NODE_VERSION }}, whose value the custom regex manager tracks.
  const nodePins = []
  let setupNodeSteps = 0
  let directNodePins = 0
  let nodeVersionFileSteps = 0
  const nodeVersionPattern = /^[0-9]+\.[0-9]+\.[0-9]+$/
  for (const { file, text } of workflows) {
    let fileSetupNodePins = 0
    for (const step of stepsOf(text).filter((candidate) => /uses: actions\/setup-node@/.test(candidate))) {
      setupNodeSteps++
      const directVersion = /^ {10}node-version: (.+)$/m.exec(step)?.[1]
      const versionFile = /^ {10}node-version-file: (\S+)$/m.exec(step)?.[1]
      assert.equal(Number(Boolean(directVersion)) + Number(Boolean(versionFile)), 1,
        `${file} setup-node steps must select exactly one version source`)
      assert.deepEqual(renovateDependencies(file, step).filter((dependency) => dependency.depName === 'node'), [],
        `${file}: the built-in github-actions manager must own the setup-node version without a duplicate custom regex extraction`)
      if (versionFile) {
        nodeVersionFileSteps++
        assert.equal(file, '.github/workflows/docs.yml', 'only the docs workflow should use a version file')
        assert.equal(versionFile, '.node-version', 'the docs workflow must use the shared Node version file')
      } else if (directVersion === '${{ env.NODE_VERSION }}') {
        assert.equal(file, '.github/workflows/release.yml', 'only the release workflow may use its Node version variable')
        assert.equal(releaseNodeVersion, nodeVersion)
      } else {
        directNodePins++
        fileSetupNodePins++
        assert.match(directVersion, nodeVersionPattern, `${file} setup-node must name an exact Node patch`)
        assert.equal(directVersion, nodeVersion, `${file} setup-node pin must match the frontend image`)
        nodePins.push({ file, manager: 'github-actions', datasource: 'github-releases', depName: 'node', packageName: 'actions/node-versions', currentValue: directVersion })
      }
    }
    assert.equal(fileSetupNodePins, [...text.matchAll(/^ {10}node-version: [0-9]+\.[0-9]+\.[0-9]+$/gm)].length,
      `Renovate must track every Node pin in ${file}: the github-actions manager extracts node-version only from setup-node steps`)
    const customNodePins = renovateCustomDependencies(file, text).filter((dependency) => dependency.depName === 'node')
    assert.deepEqual(customNodePins.map((dependency) => dependency.currentValue),
      [...text.matchAll(/^  NODE_VERSION: ([0-9]+\.[0-9]+\.[0-9]+)$/gm)].map((match) => match[1]),
      `Renovate's custom regex manager must track every NODE_VERSION in ${file} and no setup-node input`)
    nodePins.push(...customNodePins.map((dependency) => ({ file, ...dependency })))
  }
  assert.ok(setupNodeSteps > 0, 'workflows must set up Node')
  assert.ok(directNodePins > 0, 'at least one workflow must carry a direct Node pin')
  assert.equal(nodeVersionFileSteps, 1, 'the docs workflow must consume .node-version exactly once')

  assert.notEqual(renovate.enabled, false, 'Renovate must stay enabled')
  assert.ok(!(renovate.ignoreDeps ?? []).includes('node'), 'Renovate must not ignore the node dependency')
  for (const manager of ['dockerfile', 'github-actions', 'nodenv', 'custom.regex']) {
    assert.ok(!renovate.enabledManagers || renovate.enabledManagers.includes(manager), `Renovate must not disable the built-in ${manager} manager`)
    assert.notEqual(renovate[manager]?.enabled, false, `Renovate must not disable the ${manager} manager in its configuration`)
  }
  const frontendImageTag = /^FROM --platform=\$BUILDPLATFORM node:(\S+)@sha256:[0-9a-f]{64} AS frontend$/m.exec(dockerfile)?.[1]
  assert.ok(frontendImageTag, 'the frontend Node image must be digest-pinned for the dockerfile manager')
  nodePins.push({ file: 'Dockerfile', manager: 'dockerfile', datasource: 'docker', depName: 'node', packageName: 'node', currentValue: frontendImageTag })
  assert.deepEqual(renovateDependencies('.node-version', nodeVersionFile), [],
    'the built-in nodenv manager must own .node-version without a duplicate custom regex extraction')
  nodePins.push({ file: '.node-version', manager: 'nodenv', datasource: 'node-version', depName: 'node', packageName: 'node', currentValue: nodeVersionFile.trim() })
  const guidePins = renovateCustomDependencies(developmentGuidePath, developmentGuide).filter((dependency) => dependency.depName === 'node')
  assert.deepEqual(guidePins.map(({ datasource, currentValue }) => ({ datasource, currentValue })), [{ datasource: 'node-version', currentValue: nodeVersion }],
    'Renovate must update the development guide pin')
  nodePins.push(...guidePins.map((dependency) => ({ file: developmentGuidePath, ...dependency })))

  // The group must match on the dependency name: matchPackageNames compares
  // the looked-up package, which is actions/node-versions for setup-node.
  const nodeRules = renovate.packageRules.filter((rule) => rule.groupName === 'Node.js runtime')
  assert.equal(nodeRules.length, 1, 'one Renovate rule must group Node runtime updates')
  const [nodeRule] = nodeRules
  assert.ok(nodeRule.matchDepNames?.includes('node'), 'the Node group must match the dependency name node, not only package names')
  // allowedVersions sees each release as its datasource reports it, after the
  // github-actions manager's extractVersion and the node image's
  // versionCompatibility. nodejs.org, which the node-version datasource
  // reads, lists each release with a leading v, such as v24.22.1.
  const allowedVersions = /^\/(.*)\/([a-z]*)$/.exec(nodeRule.allowedVersions)
  assert.ok(allowedVersions, 'the Node group must restrict updates with an allowedVersions /regex/')
  const allowedVersion = new RegExp(allowedVersions[1], allowedVersions[2])
  const releaseForms = { 'github-releases': (version) => version, docker: (version) => version, 'node-version': (version) => `v${version}` }
  const [major, minor, patch] = nodeVersion.split('.').map(Number)
  assert.equal(major, 24, 'the frontend image must stay on the Node 24 release line')
  for (const pin of nodePins) {
    assert.equal(pin.currentValue.replace(/-.*$/, ''), nodeVersion, `${pin.file}: the ${pin.manager} Node pin must name the frontend image's release`)
    const settings = renovateRuleSettings(pin)
    assert.notEqual(settings.enabled, false, `${pin.file}: no package rule may disable the ${pin.manager} Node pin`)
    assert.equal(settings.groupName, 'Node.js runtime', `${pin.file}: the ${pin.manager} Node pin must update in the one Node pull request`)
    assert.equal(settings.allowedVersions, nodeRule.allowedVersions, `${pin.file}: the ${pin.manager} Node pin must stay on Node 24`)
    const releaseForm = releaseForms[pin.datasource]
    assert.ok(releaseForm, `${pin.file}: the workflow test does not model the ${pin.datasource} datasource`)
    for (const version of [nodeVersion, `${major}.${minor}.${patch + 1}`, `${major}.${minor + 1}.0`]) {
      assert.match(releaseForm(version), allowedVersion, `${pin.file}: Renovate must accept Node ${version} from ${pin.datasource}`)
    }
    assert.doesNotMatch(releaseForm(`${major + 1}.0.0`), allowedVersion, `${pin.file}: Renovate must not propose Node ${major + 1} from ${pin.datasource}`)
  }

  // The group takes no npm package, such as @types/node.
  const npmNames = new Set(['@types/node'])
  for (const manifest of [packageJson, docsPackageJson]) {
    for (const name of Object.keys({ ...manifest.dependencies, ...manifest.devDependencies })) npmNames.add(name)
  }
  for (const name of npmNames) {
    assert.notEqual(renovateRuleSettings({ manager: 'npm', datasource: 'npm', depName: name, packageName: name }).groupName, 'Node.js runtime',
      `the Node group must not take the npm package ${name}`)
  }
  // @types/node describes the Node API, so it stays on the runtime's release
  // line: newer types would accept APIs that Node 24 lacks.
  assert.match(packageJson.devDependencies['@types/node'], new RegExp(`^\\^${major}\\.`), '@types/node must name the Node runtime release line')
  assert.equal(renovateRuleSettings({ manager: 'npm', datasource: 'npm', depName: '@types/node', packageName: '@types/node' }).allowedVersions, `<${major + 1}.0.0`,
    'Renovate must not propose @types/node for a newer Node release line')
})

// CI's Go jobs and the release binaries use the Go that go.mod names, the
// golang images build Naabu and, in CI's image builds, EdgeWatch, and the
// guide tells contributors which Go to use. Renovate proposes each Go release
// for all of them in one pull request.
test('go.mod, the golang images, and the development guide name one Go release that Renovate updates together', () => {
  const goVersion = /^go ([0-9]+\.[0-9]+\.[0-9]+)$/m.exec(goMod)?.[1]
  assert.ok(goVersion, 'go.mod must name an exact Go release for setup-go to install')
  const toolchain = /^toolchain (\S+)$/m.exec(goMod)?.[1]
  assert.ok(toolchain === undefined || toolchain === `go${goVersion}`, 'setup-go would install the toolchain directive instead')
  let setups = 0
  for (const { file, text } of workflows) {
    for (const step of stepsOf(text).filter((candidate) => /uses: actions\/setup-go@/.test(candidate))) {
      setups++
      assert.match(step, /^ {10}go-version-file: go\.mod$/m, `${file} must set up the Go version in go.mod`)
      assert.doesNotMatch(step, /^ {10}go-version:/m, `${file} must not choose another Go version`)
    }
  }
  assert.ok(setups >= 9, `expected the CI and release Go setups, found ${setups}`)

  const images = [...dockerfile.matchAll(/^FROM (?:--platform=\S+ )?golang:([0-9]+\.[0-9]+\.[0-9]+)-alpine\S*@sha256:[0-9a-f]{64} AS (\S+)$/gm)]
  assert.deepEqual(images.map((match) => match[2]), ['naabu', 'build'])
  assert.equal(dockerfile.match(/^FROM\b.*\bgolang:/gm).length, images.length, 'every golang stage must name an exact Go release')
  for (const [, version, stage] of images) {
    assert.equal(version, goVersion, `the ${stage} stage must build with the Go release in go.mod`)
  }
  assert.deepEqual([...developmentGuide.matchAll(/\bGo ([0-9]+\.[0-9]+\.[0-9]+)\b/g)].map((match) => match[1]), [goVersion],
    'the development guide must name the Go release in go.mod')

  assert.deepEqual(renovateDependencies(developmentGuidePath, developmentGuide).filter((dependency) => dependency.depName === 'go'), [
    { datasource: 'golang-version', depName: 'go', currentValue: goVersion, currentDigest: undefined },
  ])
  const bump = renovate.packageRules.filter((rule) => rule.matchDepTypes?.includes('golang'))
  assert.deepEqual(bump.map(({ description, ...rule }) => rule), [
    { matchManagers: ['gomod'], matchDepNames: ['go'], matchDepTypes: ['golang'], rangeStrategy: 'bump' },
  ], 'Renovate must bump the go directive, which it leaves alone by default')
  const groups = renovate.packageRules.filter((rule) => rule.groupName && rule.matchDepNames?.some((name) => name === 'go' || name === 'golang'))
  assert.deepEqual(groups.map(({ description, ...rule }) => rule), [
    { matchDepNames: ['go', 'golang'], groupName: 'Go toolchain' },
  ], 'the go directive, the guide, and the golang images must update in one pull request')
})

test('scanner sandbox verification selects the live Nmap scan and pins it while inspecting proc', async (t) => {
  const expectHealth = /expect_health\(\) \{([\s\S]*?)\n\}/.exec(scannerSandboxVerifier)?.[1]
  assert.ok(expectHealth, 'the sandbox verifier checks its reported health state')
  assert.match(expectHealth, /for attempt in \$\(seq 1 300\)/,
    'the sandbox verifier waits for startup health to reach its expected state')
  assert.match(expectHealth, /sleep 0\.1/,
    'the startup health wait is bounded and polls without a long fixed sleep')
  assert.doesNotMatch(scannerSandboxVerifier, /^\s*expect_health "[^"]*limits:1000,65536/m,
    'read-only health inspection does not claim per-process resource limits')
  assert.match(scannerSandboxVerifier, /^expect_scanner_limits Nmap /m,
    'the verifier checks Nmap resource limits from its live process')
  assert.match(scannerSandboxVerifier, /^expect_scanner_limits Naabu /m,
    'the verifier checks Naabu resource limits from its live process')
  assert.match(scannerSandboxVerifier,
    /def create_job\(base, state, name, tcp_ports, udp_ports, timing, service_detection=False\):[\s\S]*?"service_detection": service_detection/,
    'the sandbox driver can enable service evidence for marker scans')
  assert.match(scannerSandboxVerifier,
    /elif command == "scanner-sandbox":[\s\S]*?request\(base, state, "GET", "\/status"\)/,
    'the sandbox verifier can read the daemon-reported scanner policy')
  assert.match(scannerSandboxVerifier,
    /expect_health "enforced - NET_RAW landlock:enforced seccomp:enforced limits:- pool:enforced,per_invocation,60000-60063,64"[\s\S]*?control_sandbox=\$\(python3 "\$workdir\/driver.py" scanner-sandbox/,
    'read-only health checks runtime confinement while daemon status checks its Nmap probe result')
  const synSection = /^# The SYN override:[\s\S]*?^resume_held_scanner$/m.exec(scannerSandboxVerifier)?.[0]
  assert.ok(synSection, 'the verifier covers the explicit SYN capability override')
  assert.match(synSection, /expect_scanner_identity "\$nmap_pid" "0000000000002000" "0000000000002000"/,
    'Nmap drops NET_ADMIN even when the SYN override grants it to the daemon')
  assert.match(synSection, /start-naabu "\$base" "\$state" slow-naabu syn/,
    'the SYN capability assertion starts Naabu with an actual SYN profile')
  assert.match(synSection, /expect_private_naabu_tmp "\$naabu_pid" "0000000000003000" "0000000000002000"/,
    'Naabu retains NET_ADMIN for its SYN discovery')
  assert.match(scannerSandboxVerifier,
    /def create_naabu_job\(base, state, name, rate=10000, scan_type="connect"\):[\s\S]*?"scan_type": scan_type/,
    'the sandbox driver can choose Naabu connect or SYN mode for held invocations')
  assert.match(scannerSandboxVerifier,
    /expect_private_naabu_tmp "\$naabu_pid" "0000000000000000" "0000000000000000"/,
    'connect-mode Naabu receives no packet capabilities')
  const markerScan = /def scan_marker\([\s\S]*?\n\ndef create_naabu_job/.exec(scannerSandboxVerifier)?.[0]
  assert.ok(markerScan, 'the sandbox verifier has a dedicated XML marker scan')
  assert.match(markerScan, /create_job\([^)]*service_detection=True\)/,
    'the XML marker scan retains Nmap service evidence in its results')

  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-scanner-pid-selector-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const proc = join(directory, 'proc')
  const selector = join(directory, 'scanner-pid-selector.sh')
  await mkdir(proc)
  await writeFile(selector, scannerPidSelector, { mode: 0o755 })

  async function addProcess(pid, state, argv) {
    const process = join(proc, String(pid))
    await mkdir(process)
    await writeFile(join(process, 'status'), `Name:\tnmap\nState:\t${state}\n`)
    await writeFile(join(process, 'cmdline'), Buffer.from(`${argv.join('\0')}\0`))
  }
  // The first `nmap` process is only the version probe. The scan is held and
  // selected by its scan-only progress option; zombies are never selected.
  await addProcess(101, 'S (sleeping)', ['nmap', '--version'])
  await addProcess(202, 'T (stopped)', ['nmap', '-n', '--stats-every', '1s'])
  await addProcess(303, 'Z (zombie)', ['nmap', '--stats-every', '1s'])

  const byName = execFileSync(selector, [proc, 'nmap'], { encoding: 'utf8' }).trim()
  const activeScan = execFileSync(selector, [proc, 'nmap', '--stats-every'], { encoding: 'utf8' }).trim()
  assert.equal(byName, '101', 'a name-only lookup reproduces the version-probe ambiguity')
  assert.equal(activeScan, '202', 'the selector returns the live scan rather than the version probe or zombie')
  const absent = spawnSync(selector, [proc, 'nmap', '--missing-scan-argument'], { encoding: 'utf8' })
  assert.equal(absent.status, 1, 'the selector fails when no live Nmap scan matches the required argument')

  assert.match(scannerSandboxVerifier, /scanner_pid_selector_source=\$script_directory\/scanner-pid-selector\.sh/)
  const lifecycleStart = scannerSandboxVerifier.indexOf('# Keep one real Nmap invocation')
  assert.notEqual(lifecycleStart, -1, 'the shared-volume lifecycle acceptance has an explicit section')
  const nmapHoldCalls = (value) => value.match(/^hold_scanner_process nmap --stats-every$/gm) ?? []
  assert.equal(nmapHoldCalls(scannerSandboxVerifier.slice(0, lifecycleStart)).length, 4,
    'the scanner-mode Nmap /proc checks pin scans selected by their scan-only argument')
  const lifecycleVerifier = scannerSandboxVerifier.slice(lifecycleStart)
  assert.equal(nmapHoldCalls(lifecycleVerifier).length, 2,
    'lifecycle containers A and C each hold one live Nmap scan')
  assert.match(lifecycleVerifier, /read -r lifecycle_nmap_host_pid lifecycle_nmap_host_starttime < <\(python3/,
    'the live container PID is bound to a host PID and process starttime')
  assert.match(lifecycleVerifier, /lifecycle_lock_path=\/var\/lib\/edgewatch\/scanner-identities\/liveness\.lock/)
  assert.match(lifecycleVerifier, /assert-liveness-fd "\$lifecycle_lock_path" "\$lifecycle_nmap_pid" "\$lifecycle_lock_identity"/,
    'the actual live Nmap process is checked for the exact inherited liveness lock')
  assert.match(lifecycleVerifier, /after inherited liveness-FD inspection/,
    'the scanner starttime is rechecked after proc descriptor inspection')
  assert.match(lifecycleVerifier, /self-absent:\$lifecycle_lock_device:\$lifecycle_lock_inode/,
    'the descriptor inspector has an explicit missing-FD negative control')
  assert.match(lifecycleVerifier, /self-required:\$lifecycle_lock_device:\$lifecycle_lock_inode/,
    'the negative control must reject a missing descriptor as such')
  assert.match(lifecycleVerifier, /lifecycle_liveness_negative_status.*= 15/s,
    'the missing-FD control checks its dedicated failure status')
  const probeDriver = scannerSandboxVerifier.match(/cat >"\$workdir\/proc-fd-probe\.go" <<'GO'\n([\s\S]*?)\nGO\nCGO_ENABLED=0 go build/)?.[1]
  assert.ok(probeDriver, 'the verifier embeds the capability-scoped proc descriptor probe')
  assert.match(probeDriver, /func assertInheritedLivenessFD/)
  assert.match(probeDriver, /target != lockPath/)
  assert.match(probeDriver, /uint64\(stat\.Dev\) != dev \|\| stat\.Ino != ino/,
    'the descriptor check binds the lock by device and inode, not pathname alone')
  assert.match(probeDriver, /flags&uint64\(unix\.O_ACCMODE\) != uint64\(unix\.O_RDONLY\)/)
  assert.match(probeDriver, /flags&uint64\(unix\.O_CLOEXEC\) != 0/)
  assert.doesNotMatch(scannerSandboxVerifier, /scanner_pid\s+nmap(?:\s*\)|\s*\|)/,
    'the verifier must not select a Nmap PID by comm alone')
  assert.ok((scannerSandboxVerifier.match(/daemon_scan_limit=2/g) ?? []).length >= 2,
    'Landlock and identity-only runs allow the required concurrent Nmap/Naabu pair')
  assert.ok((scannerSandboxVerifier.match(/expect_private_nmap_xml\s+"\$nmap_pid"/g) ?? []).length >= 2,
    'both Landlock and identity-only modes verify the owner XML descriptor')
  assert.ok((scannerSandboxVerifier.match(/Nmap XML descriptor write-open/g) ?? []).length >= 2,
    'both modes check that a peer cannot reopen the XML descriptor for writing')
  assert.match(scannerSandboxVerifier, /case "open-write":/)
  assert.match(scannerSandboxVerifier, /resume_held_scanner\n?\s*cancelled=/)
  assert.doesNotMatch(scannerSandboxVerifier, /^\s*[A-Za-z_]\w*=\$\(\s*hold_scanner_process nmap --stats-every/m,
    'the mutable PID state must be set in the verifier shell, not a command-substitution subshell')

  const marker = join(directory, 'resumed-on-exit')
  const lifecycle = spawnSync('bash', ['-c', `
    set -euo pipefail
    source "$1"
    container=fixture
    mock_state=R
    scanner_pid() { printf '4242\\n'; }
    scanner_process_starttime() { printf '987654\\n'; }
    expect_scanner_starttime() { [ "$1" = 4242 ] && [ "$2" = 987654 ]; }
    scanner_process_state() { printf '%s\\n' "$mock_state"; }
    docker() {
      [ "$1" = exec ] && [ "$2" = fixture ] && [ "$3" = kill ] || return 90
      case "$4" in
        -STOP) mock_state=T ;;
        -CONT) mock_state=R ;;
        *) return 91 ;;
      esac
    }
    fail() { printf '%s\\n' "$*" >&2; exit 92; }
    cleanup() {
      local marker_path=$1
      resume_held_scanner
      [ "$mock_state" = R ] || exit 93
      [ -z "$held_scanner_pid" ] && [ -z "$held_scanner_starttime" ] || exit 94
      printf resumed > "$marker_path"
    }
    trap 'cleanup "$2"' EXIT
    hold_scanner_process nmap --stats-every
    nmap_pid=$held_scanner_pid
    [ "$nmap_pid" = 4242 ] && [ "$held_scanner_starttime" = 987654 ]
    false
  `, 'scanner-hold-regression', join(scriptDirectory, 'scanner-process-hold.sh'), marker], { encoding: 'utf8' })
  assert.equal(lifecycle.status, 1, `the harness must preserve the forced failure: ${lifecycle.stderr}`)
  assert.equal((await readFile(marker, 'utf8')), 'resumed', 'EXIT cleanup resumes the pinned process and clears state')
})

test('CI requires and merges the privileged sandbox coverage profile', () => {
  const container = ciJobBlock('container')
  const collect = container.indexOf('Collect privileged sandbox coverage')
  const upload = container.indexOf('Upload privileged sandbox coverage')
  assert.ok(collect >= 0 && upload > collect, 'the container job must collect before uploading the profile')
  assert.match(container, /collect-sandbox-privileged-coverage\.sh edgewatch:prebuilt-amd64/)
  assert.match(container, /name: go-coverage-container-sandbox/)
  assert.match(container, /if-no-files-found: error/)

  const aggregate = ciJobBlock('test')
  assert.ok(needsOf(aggregate).includes('container'), 'the required coverage job must wait for the container profile')
  assert.match(aggregate, /CONTAINER: \$\{\{ needs\.container\.result \}\}/)
  assert.match(aggregate, /\[ "\$CONTAINER" != success \]/)
  assert.match(aggregate, /pattern: go-coverage-\*/)
  assert.match(aggregate, /store-1 store-2 store-3 other container-sandbox/)
  assert.match(aggregate, /check-go-coverage\.sh coverage\.out go-coverage-summary\.txt/)
  assert.match(aggregate, /check-diff-coverage\.mjs --language go --coverage coverage\.out/)
})

// Some sandbox code runs only in a privileged container, so a Go coverage
// gate that lacks that profile refuses changes that CI accepted, and in the
// release it would do so after the tag is public (#1970).
test('every Go coverage gate reads the privileged sandbox profile', () => {
  const gate = /check-go-coverage\.sh|check-diff-coverage\.mjs --language go\b/
  const gated = []
  for (const { file, text } of workflows) {
    for (const { name, block } of jobsOf(text)) {
      const steps = stepsOf(block)
      const firstGate = steps.findIndex((step) => gate.test(step))
      if (firstGate < 0) continue
      gated.push(`${file} ${name}`)
      const before = steps.slice(0, firstGate).join('')
      assert.match(before, /pattern: go-coverage-\*/, `${file} job ${name} applies a Go coverage gate without the CI profiles`)
      assert.match(before, /container-sandbox/, `${file} job ${name} applies a Go coverage gate without the privileged sandbox profile`)
      assert.match(before, /merge-go-coverage\.sh/, `${file} job ${name} applies a Go coverage gate to one profile`)
    }
  }
  assert.deepEqual(gated, ['.github/workflows/ci.yml test'])
  assert.ok(needsOf(jobBlock('image')).includes('ci-status'), 'the release relies on the coverage gates of the passing CI run')
})

// "Re-run failed jobs" does not repeat a shard that passed, so its coverage
// must outlive the day of the run, and a missing part must be named (#1979).
test('a CI re-run days later finds the coverage or says what is missing', () => {
  for (const [job, step] of [['go-test', 'Upload shard coverage'], ['container', 'Upload privileged sandbox coverage']]) {
    assert.match(stepBlock(ciJobBlock(job), step), /^ {10}retention-days: 7$/m, `${job} must keep its coverage for a later re-run`)
  }
  const merge = stepBlock(ciJobBlock('test'), 'Merge shard coverage')
  const script = merge.slice(merge.indexOf('run: |\n') + 'run: |\n'.length).split('\n').map((line) => line.slice(10)).join('\n')
  assert.match(script, /^\.\/scripts\/merge-go-coverage\.sh /m)
  const directory = mkdtempSync(join(tmpdir(), 'edgewatch-coverage-parts-'))
  try {
    for (const part of ['store-1', 'store-3', 'other']) mkdirSync(join(directory, 'shards', `go-coverage-${part}`), { recursive: true })
    const result = spawnSync('bash', ['-c', script], { cwd: directory, encoding: 'utf8' })
    assert.equal(result.status, 1)
    assert.match(result.stderr, /go-coverage-store-2 go-coverage-container-sandbox\b/)
    assert.doesNotMatch(result.stderr, /go-coverage-(?:store-1|store-3|other)\b/)
    assert.match(result.stderr, /use "Re-run all jobs"/)
    // With every part present, the step reaches the merge script.
    for (const part of ['store-2', 'container-sandbox']) mkdirSync(join(directory, 'shards', `go-coverage-${part}`), { recursive: true })
    mkdirSync(join(directory, 'scripts'))
    writeFileSync(join(directory, 'scripts', 'merge-go-coverage.sh'), '#!/bin/sh\nprintf "%s\\n" "$@"\n', { mode: 0o755 })
    const merged = spawnSync('bash', ['-c', script], { cwd: directory, encoding: 'utf8' })
    assert.equal(merged.status, 0, merged.stderr)
    assert.equal(merged.stdout.match(/shards\/go-coverage-/g)?.length, 5)
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})

test('pull request title edits run a small independent check', () => {
  assert.match(ciWorkflow, /^ {2}pull_request:\n {4}types: \[opened, synchronize, reopened, ready_for_review\]$/m,
    'the heavy CI workflow must not run for PR description edits')
  assert.doesNotMatch(ciWorkflow, /\bedited\b/, 'CI must not subscribe to the edited pull request action')
  assert.doesNotMatch(ciJobsSection, /^  pr-title:/m, 'the title check must be separate from the CI matrix')
  assert.match(titleWorkflow, /^name: Pull request title$/m)
  assert.match(titleWorkflow, /^ {2}pull_request:\n {4}types: \[opened, synchronize, reopened, ready_for_review, edited\]$/m,
    'title edits must run the small title workflow')
  const titleJob = jobsOf(titleWorkflow).find(({ name }) => name === 'pr-title')?.block
  assert.ok(titleJob, 'the standalone title workflow must define its check job')
  assert.deepEqual(permissionsOf(titleJob, 4), { contents: 'read' },
    'the title job must have read-only repository access')
  assert.match(titleJob, /^ {4}if: github\.event_name == 'pull_request'$/m)
  assert.match(titleJob, /node --test scripts\/check-pr-title\.test\.mjs/)
  const validateTitle = stepBlock(titleJob, 'Validate pull request title')
  assert.match(validateTitle, /^ {10}PR_TITLE: \$\{\{ github\.event\.pull_request\.title \}\}$/m,
    'the untrusted title must be passed as environment data')
  assert.match(validateTitle, /^ {8}run: node scripts\/check-pr-title\.mjs$/m)
  assert.doesNotMatch(titleJob, /npm (?:ci|install|run)/,
    'the title job must not install or run project packages')
  const titleActions = [...titleJob.matchAll(/^ {8}uses: ([^\s]+)/gm)].map(([, action]) => action)
  assert.deepEqual(titleActions, [
    'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce',
  ], 'the title job must use only pinned GitHub-maintained actions')
  assert.match(titleJob, /^ {10}persist-credentials: false$/m)
  assert.match(titleJob, /^ {10}package-manager-cache: false$/m)

  const aggregate = ciJobBlock('test')
  assert.ok(!needsOf(aggregate).includes('pr-title'), 'the heavy CI aggregate must not need the title workflow')
  assert.doesNotMatch(aggregate, /PR_TITLE_CHECK|pull-request-title/)

  const gate = stepBlock(aggregate, 'Require Go checks and test shards')
  const shell = /^ {8}run: \|\n((?: {10}.*(?:\n|$))+)/m.exec(gate)
  assert.ok(shell, 'the required-check aggregate must have an executable gate step')
  const gateScript = shell[1].split('\n').map((line) => line.slice(10)).join('\n')
  const runGate = () => spawnSync('bash', ['-c', gateScript], {
    encoding: 'utf8',
    env: {
      ...process.env,
      CHECKS: 'success',
      TESTS: 'success',
      CONTAINER: 'success',
    },
  })
  assert.equal(runGate().status, 0)
})

// A partial re-run ("Re-run failed jobs") does not repeat the image job, and
// github.run_attempt grows with every re-run. A candidate reference recomputed
// in a later job would name a tag that was never pushed, so the reference must
// flow from the image job's output, which GitHub keeps for jobs not re-run.
test('the image job publishes the pushed candidate as a digest-pinned output', () => {
  const image = jobBlock('image')
  assert.match(image, /^ {4}outputs:\n {6}candidate: \$\{\{ steps\.candidate\.outputs\.reference \}\}$/m)
  const record = stepBlock(image, 'Record the pushed candidate')
  assert.match(record, /id: candidate/)
  assert.match(record, /DIGEST: \$\{\{ steps\.push\.outputs\.digest \}\}/)
  assert.match(record, /\^sha256:\[0-9a-f\]\{64\}\$/)
  assert.match(record, /echo "reference=\$IMAGE@\$DIGEST" >> "\$GITHUB_OUTPUT"/)
  assert.ok(image.indexOf('id: push') < image.indexOf('id: candidate'), 'the candidate is recorded after the push')
})

test('every candidate consumer reads the image job output', () => {
  const consumers = jobNames.filter((name) => jobBlock(name).includes('needs.image.outputs.candidate'))
  assert.deepEqual([...consumers].sort(), ['promote-semver', 'scan', 'smoke', 'smoke-arm64'])
  for (const name of consumers) {
    const job = jobBlock(name)
    assert.ok(needsOf(job).includes('image'), `${name} must need the image job to read its output`)
    assert.match(job, /CANDIDATE: \$\{\{ needs\.image\.outputs\.candidate \}\}/)
    // The consumer refuses anything but a digest of the release repository.
    assert.match(job, /\$\{CANDIDATE#"\$REGISTRY_IMAGE@"\}|\$\{CANDIDATE#"\$IMAGE@"\}/)
    assert.match(job, /did not provide a digest-pinned candidate/)
  }

  const smoke = stepBlock(jobBlock('smoke'), 'Pull and inspect the candidate image')
  assert.match(smoke, /image="\$CANDIDATE"/)
  assert.match(smoke, /docker pull "\$image"/)

  const promote = stepBlock(jobBlock('promote-semver'), 'Promote candidate after smoke verification')
  assert.match(promote, /docker buildx imagetools create --tag "\$semver_image" "\$CANDIDATE"/)
})

test('no job other than image recomputes the attempt-scoped candidate', () => {
  // Job-level env and step scripts are the only places a job could rebuild
  // the tag; the workflow-level env is evaluated again in every job.
  assert.doesNotMatch(workflowHeader, /run_attempt|RUN_ATTEMPT|CANDIDATE_IMAGE|candidate-/)
  assert.ok(jobNames.includes('image'))
  for (const name of jobNames.filter((job) => job !== 'image')) {
    const job = jobBlock(name)
    assert.doesNotMatch(job, /run_attempt|RUN_ATTEMPT/i, `${name} must not read the run attempt`)
    assert.doesNotMatch(job, /CANDIDATE_IMAGE/, `${name} must not read the image job's candidate tag`)
    assert.doesNotMatch(job, /candidate-/, `${name} must not build a candidate tag`)
  }
})

test('smoke tests consume the candidate before semver promotion', () => {
  const smoke = jobBlock('smoke')
  assert.deepEqual(needsOf(smoke), ['binaries', 'image', 'frontend-rebuild'])
  assert.match(smoke, /Pull and inspect the candidate image/)

  // Publication stays ahead of promotion (#711): the semver and latest tags
  // are created only after the scan, both smoke jobs, and publication
  // succeed.
  const publish = jobBlock('publish-release')
  assert.deepEqual(needsOf(publish), ['binaries', 'image', 'scan', 'smoke', 'smoke-arm64'])

  const promoteSemver = jobBlock('promote-semver')
  assert.deepEqual(needsOf(promoteSemver), ['image', 'scan', 'smoke', 'smoke-arm64', 'publish-release'])
  assert.match(promoteSemver, /^ {4}if: \$\{\{ needs\.scan\.result == 'success' && needs\.smoke\.result == 'success' && needs\.smoke-arm64\.result == 'success' && needs\.publish-release\.result == 'success' \}\}$/m)

  const promoteLatest = jobBlock('promote-latest')
  assert.deepEqual(needsOf(promoteLatest), ['promote-semver', 'publish-release'])
  assert.match(promoteLatest, /needs\.promote-semver\.result == 'success'/)
})

test('a semver re-run finishes the promotion without overwriting another image', () => {
  const promote = stepBlock(jobBlock('promote-semver'), 'Promote candidate after smoke verification')
  // An existing tag is accepted only when it already names the candidate
  // digest, as after a job that failed once the tag was created.
  assert.match(promote, /candidate_digest="\$\{CANDIDATE#"\$IMAGE@"\}"/)
  assert.match(promote, /docker buildx imagetools inspect "\$semver_image" --format '\{\{json \.Manifest\}\}'/)
  assert.match(promote, /jq -r '\.digest'/)
  assert.match(promote, /= "\$candidate_digest"/)
  assert.match(promote, /already points to the verified candidate/)
  assert.match(promote, /image tag already exists; refusing to overwrite \$semver_image/)
  const accepted = promote.indexOf('already points to the verified candidate')
  const refused = promote.indexOf('refusing to overwrite')
  const created = promote.indexOf('docker buildx imagetools create')
  assert.ok(accepted < refused && refused < created, 'the overwrite guard runs before the tag is created')
})

test('the workflow documents the re-run procedure for a failed release', () => {
  assert.match(workflowHeader, /Re-run failed jobs/)
  assert.match(workflowHeader, /promote-semver/)
  assert.match(workflowHeader, /Re-run all jobs/)
})

test('release reruns replace only an abandoned draft', () => {
  const binaries = jobBlock('binaries')
  assert.match(binaries, /gh api --paginate "repos\/\$GITHUB_REPOSITORY\/releases\?per_page=100"/)
  assert.match(binaries, /select\(\.tag_name == env\.RELEASE_TAG\)/)
  assert.match(binaries, /jq -r '\.draft'/)
  assert.match(binaries, /gh api --method DELETE "repos\/\$GITHUB_REPOSITORY\/releases\/\$release_id"/)
  assert.match(binaries, /already published; refusing a mixed rerun/)
})

// npm packages run code from their authors, including native binaries that
// the frontend build loads. In a job with a write scope that code could use
// the job token, for example to push :latest or replace release assets
// (#1296), so such jobs consume artifacts that read-only jobs built.
test('no job that holds a write scope runs npm packages directly or through its scripts', async () => {
  const thirdPartyBuild = /\bnpm (?:ci|install|i|run|exec|test|rebuild)\b|\bnpx\b|\bmake (?:build|frontend|check)\b|uses: actions\/setup-node@/
  let writers = 0
  for (const { file, text } of workflows) {
    const workflowPermissions = permissionsOf(text.slice(0, text.indexOf('\njobs:\n')), 0)
    assert.equal(typeof workflowPermissions, 'object', `${file} must set its default permissions explicitly`)
    assert.notEqual(workflowPermissions, null, `${file} must set its default permissions explicitly`)
    assert.deepEqual(writeScopes(workflowPermissions), [], `${file} must default to read-only permissions`)
    for (const { name, block } of jobsOf(text)) {
      const writes = writeScopes(permissionsOf(block, 4) ?? workflowPermissions)
      if (writes.length === 0) continue
      writers++
      assert.doesNotMatch(withoutComments(block), thirdPartyBuild, `${file} job ${name} holds ${writes.join(', ')} write access and must not run npm packages`)
      for (const script of await calledScripts(workflowScriptPaths(block))) {
        const source = await readRepositoryFile(script)
        assert.doesNotMatch(withoutComments(source), thirdPartyBuild,
          `${file} job ${name} reaches ${script}, which must not run npm packages`)
      }
    }
  }
  assert.ok(writers >= 6, `expected the six release jobs that publish to hold write scopes, found ${writers}`)
  assert.deepEqual(permissionsOf(jobBlock('verify'), 4), { contents: 'read' })
})

test('workflow actions use immutable commits and started container images use digests', async () => {
  let actionCount = 0
  for (const { file, text } of workflows) {
    for (const { name, block } of jobsOf(text)) {
      for (const step of stepsOf(block)) {
        const action = /^ {8}uses: ([^\s]+)/m.exec(step)?.[1]
        if (!action || action.startsWith('./')) continue
        actionCount++
        assert.match(action, /^[^@]+@[0-9a-f]{40}$/,
          `${file} job ${name} uses ${action}; external actions must be pinned to a 40-character commit SHA`)
      }
      for (const image of literalImagesStartedByDocker(block)) {
        assert.match(image, /@sha256:[0-9a-f]{64}$/,
          `${file} job ${name} starts ${image}; literal container images must be pinned by digest`)
      }
      for (const script of await calledScripts(workflowScriptPaths(block))) {
        for (const image of literalImagesStartedByDocker(await readRepositoryFile(script))) {
          assert.match(image, /@sha256:[0-9a-f]{64}$/,
            `${file} job ${name} reaches ${script}, which starts unpinned image ${image}`)
        }
      }
    }
  }
  assert.ok(actionCount > 0, 'workflow action pins must be checked')
  assert.deepEqual(literalImagesStartedByDocker('docker run --rm alpine:3.24 true'), ['alpine:3.24'],
    'the verifier must recognize a literal image started by docker run')
  assert.deepEqual(literalImagesStartedByDocker('docker run --rm alpine:3.24@sha256:' + 'a'.repeat(64) + ' true'),
    ['alpine:3.24@sha256:' + 'a'.repeat(64)])
})

test('GoReleaser independently rebuilds candidate binaries without npm code', () => {
  const rebuild = jobBlock('go-rebuild')
  assert.deepEqual(needsOf(rebuild), ['verify'])
  assert.deepEqual(permissionsOf(rebuild, 4), { contents: 'read' })
  assert.doesNotMatch(withoutComments(rebuild), /\bnpm (?:ci|install|i|run|exec|test|rebuild)\b|\bnpx\b|setup-node/,
    'the independent Go build job must not run npm or Node package setup')
  assert.match(rebuild, /go mod download && go mod verify/)
  assert.match(rebuild, /goreleaser-action@[0-9a-f]{40}/)
  assert.match(rebuild, /release --clean --skip=publish/)
  assert.match(rebuild, /path: \$\{\{ runner\.temp \}\}\/release-candidate/,
    'the downloaded candidate must stay outside the checkout so GoReleaser sees a clean worktree')
  assert.match(rebuild, /test -f "\$RUNNER_TEMP\/release-candidate\/internal\/webui\/dist\/index\.html"/)
  assert.match(rebuild, /cmp "\$RUNNER_TEMP\/release-candidate\/release-binaries\/linux_\$\{arch\}\/edgewatch" "rebuilt-release-binaries\/linux_\$\{arch\}\/edgewatch"/)
  const binaries = jobBlock('binaries')
  assert.ok(needsOf(binaries).includes('go-rebuild'), 'release publication must wait for the independent binary comparison')
})

test('every checkout leaves the job token out of the Git configuration', () => {
  let checkouts = 0
  for (const { file, text } of workflows) {
    for (const { name, block } of jobsOf(text)) {
      for (const step of stepsOf(block)) {
        if (!/uses: actions\/checkout@/.test(step)) continue
        checkouts++
        assert.match(step, /^ {8}with:$/m, `${file} job ${name} checks out without persist-credentials: false`)
        assert.match(step, /^ {10}persist-credentials: false$/m, `${file} job ${name} checks out without persist-credentials: false`)
      }
    }
  }
  assert.ok(checkouts >= 14, `expected every workflow job to check out, found ${checkouts}`)
})

// Jobs that pull from Docker Hub without the mirror, with the reason. The key
// is the workflow file and the job.
const jobsWithoutDockerHubMirror = {}

// What a step pulls from Docker Hub: an image it names, an image that a script
// it runs names, or the pinned images behind an image build.
async function dockerHubPulls(step) {
  const pulls = [...step.matchAll(/docker\.io\/[a-z0-9][^\s"'\]]*/g)].map(([image]) => image)
  if (/uses: docker\/build-push-action@/.test(step)) pulls.push('the base images of the Dockerfile')
  if (/uses: docker\/setup-(?:qemu|buildx)-action@/.test(step) && pulls.length === 0) pulls.push('the default image of the action')
  // Shell scripts run Docker; the tests, such as this file, only name images.
  for (const [, path] of step.matchAll(/(?:^|[\s"'])(?:\.\/)?(scripts\/[A-Za-z0-9_.-]+\.sh)\b/gm)) {
    const script = await readRepositoryFile(path)
    if (/^[^#\n]*docker\.io\/[a-z0-9]/m.test(script)) pulls.push(`an image of ${path}`)
  }
  return pulls
}

// Docker Hub refused pulls on 16 December 2026, and CI failed (#1904). The
// release and the daily scan pull the same images (#1987).
test('every job that pulls from Docker Hub uses the mirror for daemon and BuildKit pulls', async () => {
  const pulling = []
  for (const { file, text } of workflows) {
    for (const { name, block } of jobsOf(text)) {
      const steps = stepsOf(block)
      const pulls = await Promise.all(steps.map(dockerHubPulls))
      const firstPull = pulls.findIndex((images) => images.length > 0)
      if (firstPull < 0) continue
      const key = `${file} ${name}`
      pulling.push(key)
      if (jobsWithoutDockerHubMirror[key]) continue
      const mirror = steps.findIndex((step) => step.startsWith('      - name: Configure Docker Hub mirror\n'))
      assert.ok(mirror >= 0 && mirror < firstPull, `${key} pulls ${pulls[firstPull][0]} without the Docker Hub mirror`)
      assert.match(steps[mirror], /CI_RUNNER_ENVIRONMENT: \$\{\{ runner\.environment \}\}/)
      assert.match(steps[mirror], /run: \.\/scripts\/configure-ci-docker-mirror\.sh/)
      const login = steps.findIndex((step) => /uses: docker\//.test(step))
      assert.ok(login < 0 || mirror < login, `${key} must restart Docker for the mirror before it uses Docker`)
      for (const step of steps.filter((step) => /uses: docker\/setup-buildx-action@/.test(step))) {
        assert.match(step, /buildkitd-config-inline: \|\n +\[registry\."docker\.io"\]\n +mirrors = \["mirror\.gcr\.io"\]/,
          `${key} must give BuildKit the mirror, because it does not use the Docker daemon's`)
      }
    }
  }
  assert.deepEqual(pulling.sort(), [
    '.github/workflows/ci.yml arm64-sandbox',
    '.github/workflows/ci.yml container',
    '.github/workflows/release.yml image',
    '.github/workflows/release.yml scan',
    '.github/workflows/scheduled.yml published-image',
  ])
  for (const key of Object.keys(jobsWithoutDockerHubMirror)) assert.ok(pulling.includes(key), `${key} no longer needs its mirror exception`)
})

// After the release is public, a promotion job must depend on GHCR alone.
// imagetools copies manifests without a BuildKit container.
test('the promotion jobs pull nothing from Docker Hub', async () => {
  for (const name of ['promote-semver', 'promote-latest']) {
    const block = jobBlock(name)
    assert.doesNotMatch(block, /uses: docker\/(?:setup-|build-)/, `${name} must not start BuildKit or QEMU`)
    for (const step of stepsOf(block)) assert.deepEqual(await dockerHubPulls(step), [], name)
    assert.doesNotMatch(block, /docker (?:pull|run|build)\b|docker buildx (?:build|bake|create)\b/, `${name} only copies manifests`)
    assert.match(block, /docker buildx imagetools create/)
  }
})

const pinnedImage = (repository, tag) => new RegExp(`^docker\\.io/${repository.replace('/', '\\/')}:${tag}@sha256:[0-9a-f]{64}$`)

// setup-qemu-action otherwise runs docker.io/tonistiigi/binfmt:latest
// privileged, and setup-buildx-action starts moby/buildkit:buildx-stable-1,
// which builds and pushes the attested image (#1331).
test('the QEMU, BuildKit, and SBOM generator images are pinned by digest', () => {
  const binfmt = new Set()
  const buildkit = new Set()
  for (const { file, text } of workflows) {
    for (const { name, block } of jobsOf(text)) {
      for (const step of stepsOf(block)) {
        if (/uses: docker\/setup-qemu-action@/.test(step)) {
          const image = /^ {10}image: (\S+)$/m.exec(step)?.[1]
          assert.match(image ?? '', pinnedImage('tonistiigi/binfmt', 'qemu-v\\d+\\.\\d+\\.\\d+'), `${file} job ${name} must pin the binfmt image`)
          assert.match(step, /^ {10}cache-image: false$/m, `${file} job ${name} must pull binfmt from the registry, not an Actions cache`)
          binfmt.add(image)
        }
        if (/uses: docker\/setup-buildx-action@/.test(step)) {
          const image = /^ {10}driver-opts: image=(\S+)$/m.exec(step)?.[1]
          assert.match(image ?? '', pinnedImage('moby/buildkit', 'v\\d+\\.\\d+\\.\\d+'), `${file} job ${name} must pin the BuildKit image`)
          buildkit.add(image)
        }
      }
    }
  }
  assert.equal(binfmt.size, 1, `every workflow must use one binfmt pin: ${[...binfmt]}`)
  assert.equal(buildkit.size, 1, `every workflow must use one BuildKit pin: ${[...buildkit]}`)
  const sbom = /^ {10}sbom: generator=(\S+)$/m.exec(stepBlock(jobBlock('image'), 'Build and push image'))?.[1]
  assert.match(sbom ?? '', pinnedImage('docker/buildkit-syft-scanner', '\\d+\\.\\d+\\.\\d+'))
  assert.match(jobBlock('image'), /uses: docker\/setup-buildx-action@/, 'the image job sets up the pinned BuildKit')
})

test('Renovate updates every pinned image, package, and the Naabu release', () => {
  const pinnedFiles = [...workflows, { file: scanScriptPath, text: scanScript }]
  let images = 0
  for (const { file, text } of pinnedFiles) {
    const pinned = [...text.matchAll(/docker\.io\/[^\s:@]+:[^\s@]+@sha256:[0-9a-f]{64}/g)].map((match) => match[0])
    images += pinned.length
    const extracted = renovateDependencies(file, text)
      .filter((dependency) => dependency.datasource === 'docker')
      .map(({ depName, currentValue, currentDigest }) => `${depName}:${currentValue}@${currentDigest}`)
    assert.deepEqual(extracted.sort(), pinned.sort(), `Renovate must update every digest-pinned image in ${file}`)
  }
  assert.ok(images >= 7, `expected the digest-pinned images, found ${images}`)
  assert.match(scanScript, /^grype_image=docker\.io\/anchore\/grype:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/m)

  const binfmtVersioning = renovate.packageRules.find((rule) => rule.matchDepNames?.includes('docker.io/tonistiigi/binfmt'))?.versioning
  assert.match(binfmtVersioning ?? '', /^regex:/)
  for (const { currentValue } of renovateDependencies('.github/workflows/release.yml', workflow).filter((dependency) => dependency.depName === 'docker.io/tonistiigi/binfmt')) {
    assert.match(currentValue, new RegExp(binfmtVersioning.slice('regex:'.length)))
  }

  // The tag and the commit change together, so the Dockerfile's check and
  // scripts/verify-naabu-pin.sh keep passing on a Renovate update.
  assert.deepEqual(renovateDependencies('Dockerfile', dockerfile).filter((dependency) => dependency.datasource === 'github-tags'), [
    { datasource: 'github-tags', depName: 'projectdiscovery/naabu', currentValue: dockerfileArg('NAABU_VERSION'), currentDigest: dockerfileArg('NAABU_COMMIT') },
  ])
  const naabuXNetVersion = dockerfileArg('NAABU_X_NET_VERSION')
  const [naabuXNetMajor, naabuXNetMinor] = naabuXNetVersion.slice(1).split('.').map(Number)
  assert.ok(naabuXNetMajor > 0 || (naabuXNetMajor === 0 && naabuXNetMinor >= 64),
    'the Naabu build must use x/net v0.64.0 or newer for GO-2026-7051 and GO-2026-7052')
  assert.deepEqual(renovateDependencies('Dockerfile', dockerfile).filter((dependency) => dependency.datasource === 'go'), [
    { datasource: 'go', depName: 'golang.org/x/net', currentValue: naabuXNetVersion, currentDigest: undefined },
    { datasource: 'go', depName: 'github.com/yuin/goldmark', currentValue: dockerfileArg('NAABU_GOLDMARK_VERSION'), currentDigest: undefined },
    { datasource: 'go', depName: 'github.com/klauspost/compress', currentValue: dockerfileArg('NAABU_COMPRESS_VERSION'), currentDigest: undefined },
    { datasource: 'go', depName: 'github.com/andybalholm/brotli', currentValue: dockerfileArg('NAABU_BROTLI_VERSION'), currentDigest: undefined },
  ])
  // Naabu imports Goldmark v1 by its module path; v2 is the separate module
  // github.com/yuin/goldmark/v2, which go get cannot select for that path.
  const goldmark = renovateCustomDependencies('Dockerfile', dockerfile).find((dependency) => dependency.depName === 'github.com/yuin/goldmark')
  assert.equal(renovateRuleSettings(goldmark).allowedVersions, '<2.0.0', 'Renovate must not propose Goldmark v2 for the v1 module path that Naabu imports')
  const apkPins = assertApkPinsManaged(dockerfile)
  assert.ok(apkPins.includes('zlib=1.3.2-r1') || apkPins.some((pin) => pin.startsWith('zlib=')), 'the image pins zlib')
  assertAlpineRepologyMatchesBases(dockerfile)
  assertBusyboxPinsTogether(dockerfile)
  const govulncheck = /^GOVULNCHECK_VERSION \?= (\S+)$/m.exec(makefile)?.[1]
  assert.deepEqual(renovateDependencies('Makefile', makefile), [{ datasource: 'go', depName: 'golang.org/x/vuln', currentValue: govulncheck, currentDigest: undefined }])

  const npmAge = renovate.packageRules.find((rule) => rule.matchDatasources?.includes('npm') && rule.minimumReleaseAge)
  assert.equal(npmAge?.minimumReleaseAge, '3 days')
})

test('Renovate tracks golangci-lint from its GitHub Releases repository', () => {
  const version = golangciLintVersion.trim()
  assert.match(version, /^v[0-9]+\.[0-9]+\.[0-9]+$/)
  assert.deepEqual(renovateDependencies('.golangci-lint-version', golangciLintVersion), [
    { datasource: 'github-releases', depName: 'golangci-lint', currentValue: version, currentDigest: undefined },
  ])
  const manager = renovate.customManagers.find((entry) => entry.datasourceTemplate === 'github-releases' && entry.packageNameTemplate === 'golangci/golangci-lint')
  assert.ok(manager, 'Renovate must query golangci/golangci-lint GitHub releases')
  assert.equal(manager.depNameTemplate, 'golangci-lint', 'the dependency dashboard should show golangci-lint')
  assert.ok(manager.managerFilePatterns.some((pattern) => new RegExp(/^\/(.*)\/([a-z]*)$/.exec(pattern)?.[1] ?? 'a^').test('.golangci-lint-version')))
})

test('the Alpine package repository stays aligned with every Dockerfile base image', () => {
  assertAlpineRepologyMatchesBases(dockerfile)
  const frontendBase = /^FROM --platform=\$BUILDPLATFORM (node:\S+) AS frontend$/m.exec(dockerfile)
  assert.ok(frontendBase, 'the current frontend Node base image marker must exist')
  const currentAlpineMinor = /-alpine3\.(\d+)(?=\.|@|$)/.exec(frontendBase[1])?.[1]
  assert.ok(currentAlpineMinor, 'the frontend Node base image must specify its Alpine minor')
  const mismatchedAlpineMinor = currentAlpineMinor === '24' ? '25' : '24'
  const mismatchedImage = frontendBase[1].replace(
    /-alpine3\.\d+(?=\.|@|$)/,
    `-alpine3.${mismatchedAlpineMinor}`,
  )
  const mismatchedBase = dockerfile.replace(frontendBase[0], frontendBase[0].replace(frontendBase[1], mismatchedImage))
  assert.notEqual(mismatchedBase, dockerfile, 'the mismatch fixture must change one actual Dockerfile base')
  assert.throws(() => assertAlpineRepologyMatchesBases(mismatchedBase), /must match Renovate's alpine_3_\d+ package repository/)
})

test('the apk pin check sees unpinned packages on Dockerfile continuation lines', () => {
  const wrappedInstall = [
    'FROM alpine:3.24.2',
    'RUN apk add --no-cache ca-certificates=20260909-r0 \\',
    '    git=2.54.0-r0 \\',
    '    new-package \\',
    '    && echo done',
  ].join('\n') + '\n'
  assert.throws(() => assertApkPinsManaged(wrappedInstall), /apk package new-package must be pinned to a version/)
  assert.deepEqual(apkPackagePins('FROM alpine:3.24.2\nRUN \\ \t\n    apk add --no-cache zlib=1.3.2-r1\n'), ['zlib=1.3.2-r1'])
})

const apkPinCheck = resolve(repositoryRoot, 'scripts', 'check-apk-pins.sh')
const alpineBranch = `3.${/^alpine_3_(\d+)\//.exec(renovate.customManagers.find((manager) => manager.datasourceTemplate === 'repology')?.packageNameTemplate ?? '')?.[1]}`

// An Alpine mirror on disk that serves an APKINDEX.tar.gz for each
// architecture and repository of one branch, listing the given NAME=VERSION
// packages.
async function createAlpineMirror(t, branch, indexes) {
  const mirror = await mkdtemp(join(tmpdir(), 'edgewatch-alpine-mirror-'))
  t.after(() => rm(mirror, { recursive: true, force: true }))
  for (const [architecture, repositories] of Object.entries(indexes)) {
    for (const [repository, packages] of Object.entries(repositories)) {
      const directory = join(mirror, `v${branch}`, repository, architecture)
      await mkdir(directory, { recursive: true })
      const records = packages.map((pin) => {
        const [name, version] = pin.split('=')
        return `C:Q1fixture=\nP:${name}\nV:${version}\nA:${architecture}\n`
      })
      await writeFile(join(directory, 'APKINDEX'), records.join('\n') + '\n')
      execFileSync('tar', ['-czf', 'APKINDEX.tar.gz', 'APKINDEX'], { cwd: directory })
    }
  }
  return mirror
}

function runApkPinCheck(mirror, dockerfilePath) {
  return spawnSync(apkPinCheck, [dockerfilePath], {
    encoding: 'utf8',
    env: { ...process.env, ALPINE_MIRROR: `file://${mirror}` },
  })
}

// Alpine removes a pinned build when it publishes an update, and only an
// image build without a cache notices (#1620).
test('the apk pin check accepts current pins and names each stale one with the published version', async (t) => {
  assert.match(alpineBranch, /^3\.\d+$/)
  const installs = apkInstalls(dockerfile)
  const shared = [...new Set(installs.flatMap((install) => install.shared))].sort()
  const own = (architecture) => [...new Set(installs.flatMap((install) => install[architecture]))].sort()
  const total = shared.length + own('amd64').length + own('arm64').length
  assert.ok(shared.length >= 3, 'the image pins several apk packages')
  const half = Math.ceil(shared.length / 2)
  const index = (main, architecture) => ({ main: ['unrelated-package=1.0-r0', ...main, ...own(architecture)], community: shared.slice(half) })
  const current = await createAlpineMirror(t, alpineBranch, {
    x86_64: index(shared.slice(0, half), 'amd64'),
    aarch64: index(shared.slice(0, half), 'arm64'),
  })
  const passed = runApkPinCheck(current, resolve(repositoryRoot, 'Dockerfile'))
  assert.equal(passed.status, 0, passed.stderr)
  assert.deepEqual([...passed.stdout.matchAll(/^current: (.+) \(Alpine v(\S+)\)$/gm)].map(([, pin, branch]) => `${branch} ${pin}`).sort(),
    [...shared, ...own('amd64').map((pin) => `${pin} for x86_64`), ...own('arm64').map((pin) => `${pin} for aarch64`)]
      .map((pin) => `${alpineBranch} ${pin}`).sort(), 'the script must check every pin that the workflow test reads')
  assert.match(passed.stdout, new RegExp(`^all ${total} apk pins in .*Dockerfile are current for x86_64 aarch64$`, 'm'))

  const [updated, removed] = shared
  const updatedName = updated.split('=')[0]
  const removedName = removed.split('=')[0]
  const stale = await createAlpineMirror(t, alpineBranch, {
    x86_64: index([`${updatedName}=99.0-r0`, ...shared.slice(1, half)], 'amd64'),
    aarch64: index([`${updatedName}=99.0-r0`, ...shared.slice(2, half)], 'arm64'),
  })
  const failed = runApkPinCheck(stale, resolve(repositoryRoot, 'Dockerfile'))
  assert.equal(failed.status, 1, failed.stderr)
  assert.ok(failed.stderr.includes(`stale: ${updated} is no longer in the Alpine v${alpineBranch} index; it lists\n  x86_64: ${updatedName}=99.0-r0\n  aarch64: ${updatedName}=99.0-r0\n`), failed.stderr)
  assert.ok(failed.stderr.includes(`stale: ${removed} is no longer in the Alpine v${alpineBranch} index; it lists\n  aarch64: no ${removedName} package\n`), failed.stderr)
  assert.match(failed.stderr, new RegExp(`^2 of ${total} apk pins in .*Dockerfile are stale; update them to the listed versions$`, 'm'))
  assert.doesNotMatch(failed.stderr, /^split:/m)
  assert.equal([...failed.stdout.matchAll(/^current: /gm)].length, total - 2)
})

// Dockerfiles for a split of BusyBox in which only x86_64 has the new build
// (#1921): with one pin per package, and with the pins per architecture that
// the maintainer guide documents. Both keep the other pins and commands of the
// Dockerfile, which may itself have either form.
function busyboxSplit() {
  const lines = /^```dockerfile\n(ARG TARGETARCH\n[^`]*?)\n```$/m.exec(contributingGuide)?.[1]
  assert.ok(lines, 'the maintainer guide must document the pins per architecture')
  const newVersion = /amd64\) set -- busybox=(\S+)/.exec(lines)?.[1]
  const oldVersion = /arm64\) set -- busybox=(\S+)/.exec(lines)?.[1]
  assert.ok(newVersion && oldVersion && newVersion !== oldVersion, 'the maintainer guide must show different BusyBox builds')

  const isBusybox = (pin) => /^(?:busybox|busybox-binsh|ssl_client)=/.test(pin)
  const busybox = (version) => ['busybox', 'busybox-binsh', 'ssl_client'].map((name) => `${name}=${version}`)
  const inReviewedOrder = (pins) => apkPackagePins('RUN ' + reviewedReleaseRunForms.get('final')[0])
    .map((reviewed) => pins.find((pin) => pin.split('=')[0] === reviewed.split('=')[0])).filter(Boolean)
  const others = inReviewedOrder(runtimeApkPins(dockerfile, 'amd64').filter((pin) => !isBusybox(pin)))
  const start = dockerfile.indexOf('\n', dockerfile.lastIndexOf('\nFROM ') + 1) + 1
  const end = dockerfile.indexOf(' \\\n    && mkdir ', start)
  assert.ok(start > 0 && end > start, 'the runtime stage must start with its apk add')
  const withInstall = (install) => dockerfile.slice(0, start) + install + dockerfile.slice(end)
  const withLines = (text) => withInstall([text, ...others].join(' '))
  return {
    newVersion,
    oldVersion,
    busybox,
    others,
    lines,
    withLines,
    perArchitecture: withLines(lines),
    singlePin: (version) => withInstall(['RUN apk add --no-cache', ...inReviewedOrder([...busybox(version), ...others])].join(' ')),
    mirror(t, x86_64, aarch64) {
      const unsplit = [...apkInstalls(dockerfile).slice(0, -1).flatMap(({ shared }) => shared), ...others]
      return createAlpineMirror(t, alpineBranch, {
        x86_64: { main: [...busybox(x86_64), ...unsplit], community: [] },
        aarch64: { main: [...busybox(aarch64), ...unsplit], community: [] },
      })
    },
  }
}

// Run the check on a Dockerfile given as text.
async function apkPinChecker(t) {
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-apk-dockerfile-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  return async (mirror, source) => {
    await writeFile(join(directory, 'Dockerfile'), source)
    return runApkPinCheck(mirror, join(directory, 'Dockerfile'))
  }
}

test('the apk pin check reports a split when no version is in both Alpine indexes', async (t) => {
  const { newVersion, oldVersion, others, singlePin, mirror } = busyboxSplit()
  const check = await apkPinChecker(t)
  const total = new Set(apkPackagePins(singlePin(newVersion))).size
  const split = await mirror(t, newVersion, oldVersion)
  const lines = (source, name) => dockerfileInstructions(source)
    .filter((instruction) => instruction.name === 'RUN' && instruction.args.includes(` ${name}=`)).map(({ line }) => line).join(',')

  // Neither the old nor the new version may be recommended: each breaks the
  // platform that does not have it.
  for (const version of [oldVersion, newVersion, '1.0-r0']) {
    const result = await check(split, singlePin(version))
    assert.equal(result.status, 1, result.stderr)
    for (const name of ['busybox', 'busybox-binsh', 'ssl_client']) {
      assert.ok(result.stderr.includes(`split: ${name}=${version} cannot match both architectures, because the Alpine v${alpineBranch} indexes list different builds\n` +
        `  x86_64: ${name}=${newVersion}\n  aarch64: ${name}=${oldVersion}\n  Dockerfile lines: ${lines(singlePin(version), name)}\n`), result.stderr)
    }
    assert.match(result.stderr, new RegExp(`^3 of ${total} apk pins in .*Dockerfile cannot match both architectures; do not update them to one version, but follow "Alpine version splits" in the maintainer guide$`, 'm'))
    assert.doesNotMatch(result.stderr, /stale|update them to the listed versions/)
    assert.equal([...result.stdout.matchAll(/^current: /gm)].length, total - 3)
  }

  // A stale pin next to a split still gets its update.
  const zlib = others.find((pin) => pin.startsWith('zlib='))
  const both = await check(split, singlePin(oldVersion).replace(zlib, 'zlib=0.1-r0'))
  assert.equal(both.status, 1, both.stderr)
  assert.ok(both.stderr.includes(`stale: zlib=0.1-r0 is no longer in the Alpine v${alpineBranch} index; it lists\n  x86_64: ${zlib}\n  aarch64: ${zlib}\n`), both.stderr)
  assert.match(both.stderr, new RegExp(`^3 of ${total} apk pins .* cannot match both architectures;`, 'm'))
  assert.match(both.stderr, new RegExp(`^1 of ${total} apk pins .* are stale; update them to the listed versions$`, 'm'))
  assert.match(contributingGuide, /^### Alpine version splits$/m,
    'the check must name a section of the maintainer guide')
})

// The build stages run on the build platform, so they keep one pin during a
// split. After the runtime stage pins the package per architecture, the check
// must show that only the build stages are left.
test('the apk pin check names the lines of a split pin that build stages still share', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-apk-split-lines-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const mirror = await createAlpineMirror(t, '3.24', {
    x86_64: { main: ['ca-certificates=2-r0', 'zlib=1.0-r0'], community: [] },
    aarch64: { main: ['ca-certificates=1-r0', 'zlib=1.0-r0'], community: [] },
  })
  const check = async (runtime) => {
    await writeFile(join(directory, 'Dockerfile'), [
      'FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine3.24 AS first',
      'RUN apk add --no-cache ca-certificates=1-r0',
      'FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine3.24 AS second',
      'RUN apk add --no-cache zlib=1.0-r0 \\',
      '    ca-certificates=1-r0',
      'FROM alpine:3.24.2',
      ...runtime,
    ].join('\n') + '\n')
    return runApkPinCheck(mirror, join(directory, 'Dockerfile'))
  }
  const split = (lines) => 'split: ca-certificates=1-r0 cannot match both architectures, because the Alpine v3.24 indexes list different builds\n' +
    `  x86_64: ca-certificates=2-r0\n  aarch64: ca-certificates=1-r0\n  Dockerfile lines: ${lines}\n`

  const before = await check(['RUN \\', '  # The runtime stage.', '  apk add --no-cache ca-certificates=1-r0 zlib=1.0-r0'])
  assert.equal(before.status, 1, before.stderr)
  assert.ok(before.stderr.includes(split('2,4,7')), before.stderr)
  assert.match(before.stderr, /^1 of 2 apk pins /m, 'a pin that stages share counts once')

  const after = await check([
    'ARG TARGETARCH',
    'RUN case "${TARGETARCH}" in amd64) set -- ca-certificates=2-r0 ;; arm64) set -- ca-certificates=1-r0 ;; *) echo "no apk pins for ${TARGETARCH}" >&2; exit 1 ;; esac && apk add --no-cache "$@" zlib=1.0-r0',
  ])
  assert.equal(after.status, 1, after.stderr)
  assert.ok(after.stderr.includes(split('2,4')), after.stderr)
  assert.match(after.stderr, /^1 of 4 apk pins /m)
  assert.match(after.stdout, /^current: ca-certificates=2-r0 for x86_64 /m)
  assert.match(after.stdout, /^current: ca-certificates=1-r0 for aarch64 /m)
})

test('the apk pin check compares a pin per architecture only with its own index', async (t) => {
  const { newVersion, oldVersion, busybox, perArchitecture, singlePin, mirror } = busyboxSplit()
  const check = await apkPinChecker(t)
  const split = await mirror(t, newVersion, oldVersion)
  const passed = await check(split, perArchitecture)
  assert.equal(passed.status, 0, passed.stderr)
  assert.equal(passed.stderr, '')
  for (const [architecture, version] of [['x86_64', newVersion], ['aarch64', oldVersion]]) {
    for (const pin of busybox(version)) {
      assert.ok(passed.stdout.includes(`current: ${pin} for ${architecture} (Alpine v${alpineBranch})\n`), passed.stdout)
    }
  }
  assert.match(passed.stdout, new RegExp(`^all ${new Set(apkPackagePins(perArchitecture)).size} apk pins in .*Dockerfile are current for x86_64 aarch64$`, 'm'))

  // Each index has the other architecture's pin, but not its own.
  const swapped = await check(await mirror(t, oldVersion, newVersion), perArchitecture)
  assert.equal(swapped.status, 1, swapped.stderr)
  assert.ok(swapped.stderr.includes(`stale: busybox=${newVersion} for x86_64 is no longer in the Alpine v${alpineBranch} index; it lists\n  x86_64: busybox=${oldVersion}\n`), swapped.stderr)
  assert.ok(swapped.stderr.includes(`stale: busybox=${oldVersion} for aarch64 is no longer in the Alpine v${alpineBranch} index; it lists\n  aarch64: busybox=${newVersion}\n`), swapped.stderr)
  assert.doesNotMatch(swapped.stderr, /^(?:split|note):/m)

  // Renovate proposes one version for both pins. That fails during the split.
  const sameVersion = perArchitecture.replaceAll(`=${oldVersion}`, `=${newVersion}`)
  const early = await check(split, sameVersion)
  assert.equal(early.status, 1, early.stderr)
  assert.ok(early.stderr.includes(`stale: busybox=${newVersion} for aarch64 is no longer`), early.stderr)
  assert.doesNotMatch(early.stderr, /for x86_64 is no longer|^note:/m)

  // After the split, the old pin is stale and one pin is enough again.
  const joined = await mirror(t, newVersion, newVersion)
  const over = await check(joined, perArchitecture)
  assert.equal(over.status, 1, over.stderr)
  assert.ok(over.stderr.includes(`stale: busybox=${oldVersion} for aarch64 is no longer`), over.stderr)
  const note = `note: the split of busybox is over; replace its pins per architecture with one pin, busybox=${newVersion}\n`
  assert.equal(over.stderr.split(note).length, 2, over.stderr)
  const leftover = await check(joined, sameVersion)
  assert.equal(leftover.status, 0, leftover.stderr)
  assert.ok(leftover.stderr.includes(note), leftover.stderr)
  const single = await check(joined, singlePin(newVersion))
  assert.equal(single.status, 0, single.stderr)
  assert.equal(single.stderr, '')
})

test('the runtime stage may pin packages per architecture only in the documented form', async (t) => {
  const { newVersion, oldVersion, busybox, others, lines, withLines, perArchitecture, singlePin, mirror } = busyboxSplit()
  const buildArgs = releaseImageBuildArgs()
  const violations = (source, args = buildArgs) => releaseDockerfileRunViolations(source, args)
  assert.deepEqual(violations(singlePin(newVersion)), [])
  for (const TARGETARCH of ['amd64', 'arm64']) {
    assert.deepEqual(violations(perArchitecture, { ...buildArgs, TARGETOS: 'linux', TARGETARCH }), [])
  }
  assert.deepEqual(violations(perArchitecture), [])
  assert.deepEqual(runtimeApkPins(perArchitecture, 'amd64'), [...busybox(newVersion), ...others])
  assert.deepEqual(runtimeApkPins(perArchitecture, 'arm64'), [...busybox(oldVersion), ...others])

  // Renovate reads the pins of both architectures and keeps them in one group.
  assertApkPinsManaged(perArchitecture)
  assertBusyboxPinsTogether(perArchitecture)
  assert.deepEqual(renovateDependencies('Dockerfile', perArchitecture)
    .filter(({ depName }) => depName === 'busybox').map(({ currentValue }) => currentValue), [newVersion, oldVersion])
  assert.throws(() => assertBusyboxPinsTogether(perArchitecture.replace(`ssl_client=${oldVersion}`, `ssl_client=${newVersion}`)),
    /same revision on arm64/)

  const check = await apkPinChecker(t)
  // An empty mirror: the check must refuse these before it reads an index.
  const emptyMirror = await createAlpineMirror(t, alpineBranch, {})
  const zlib = others.find((pin) => pin.startsWith('zlib='))
  const withoutArg = lines.replace('ARG TARGETARCH\n', '')
  const edited = (...change) => withLines(lines.replace(...change))

  // Docker drops a comment line inside a RUN, so it changes nothing.
  const withComment = (source) => source.replace(/^ {6}arm64\) set --/m, '# aarch64 is behind.\n$&')
  const commented = withComment(perArchitecture)
  assert.notEqual(commented, perArchitecture)
  assert.deepEqual(violations(commented), [])
  assertBusyboxPinsTogether(commented)
  assert.deepEqual(apkInstalls(commented), apkInstalls(perArchitecture))
  const accepted = await check(await mirror(t, newVersion, oldVersion), commented)
  assert.equal(accepted.status, 0, accepted.stderr)

  for (const [name, source, expected] of [
    ['an unknown architecture', edited('arm64) set', 'riscv64) set'), /expected arm64\) but found riscv64\)/],
    ['an additional architecture', edited('      *) echo "no apk', `      riscv64) set -- ${busybox(oldVersion).join(' ')} ;; \\\n      *) echo "no apk`), /expected \*\) but found riscv64\)/],
    ['a missing architecture', edited(/^ {6}arm64\) set.*\n/m, ''), /expected arm64\) but found \*\)/],
    ['a missing fallback', edited(/^ {6}\*\) echo "no apk.*\n/m, ''), /expected \*\) but found esac/],
    ['a fallback that continues', edited(/(\*\) echo "no apk[^;]*); exit 1/, '$1'), /expected >&2; but found >&2/],
    ['no pin for either architecture', edited(/(?:amd64|arm64)\) set -- [^;]*/g, (arm) => arm.slice(0, arm.indexOf('--') + 3)), /same apk packages in the same order/],
    ['an unpinned package', edited(`ssl_client=${oldVersion}`, 'ssl_client'), /apk package ssl_client must be pinned to a version/],
    ['a command as a pin', edited(`ssl_client=${oldVersion}`, '$(npm ci)'), /apk package \$\(npm must be pinned to a version/],
    ['an unpinned package after a comment line', withComment(edited(`ssl_client=${oldVersion}`, 'ssl_client')), /apk package ssl_client must be pinned to a version/],
    ['a command as a version after a comment line', withComment(edited(`ssl_client=${oldVersion}`, 'ssl_client=$(</dev/tcp/x/1)')), /apk package ssl_client=\$\(<\/dev\/tcp\/x\/1\) must be pinned to a version/],
    ['a package of one architecture only', edited(` ssl_client=${oldVersion}`, ''), /same apk packages in the same order/],
    ['a package that one architecture pins twice', edited(`ssl_client=${newVersion}`, `busybox=${newVersion}`), /apk package busybox is pinned more than once/],
    ['a package that is also in the shared list', perArchitecture.replace(zlib, `${zlib} ssl_client=${newVersion}`), /apk package ssl_client is pinned more than once/],
    ['another command for one architecture', edited('amd64) set', 'amd64) npm ci && set'), /expected set but found npm/],
    ['another selector', edited('case "${TARGETARCH}"', 'case "$(uname -m)"'), /expected "\$\{TARGETARCH\}" but found "\$\(uname/],
    ['a list without quotes', edited('"$@"', '$@'), /expected "\$@" but found \$@/],
    ['an install for each architecture', edited(/\) set -- /g, ') apk add --no-cache '), /expected set but found apk/],
    ['no ARG TARGETARCH', withLines(withoutArg), /must declare ARG TARGETARCH first/],
    ['an ARG TARGETARCH with a default', withLines(`ARG TARGETARCH=amd64\n${withoutArg}`), /must declare ARG TARGETARCH first, without a default/],
    ['a late ARG TARGETARCH', withLines(withoutArg).replace('ENTRYPOINT ["edgewatch"]', 'ARG TARGETARCH\n$&'), /must declare ARG TARGETARCH first/],
    // The naabu stage declares ARG TARGETARCH but runs on the build platform.
    ['a stage on the build platform', perArchitecture.replace(/^RUN apk add --no-cache(?= ca-certificates=\S+ git=)/m, () => withoutArg), /only a stage without --platform/],
  ]) {
    assert.notEqual(source, perArchitecture, `${name} must change the fixture`)
    assert.ok(violations(source).length > 0, `the workflow test must refuse ${name}`)
    const result = await check(emptyMirror, source)
    assert.equal(result.status, 2, `${name}: ${result.stdout}${result.stderr}`)
    assert.match(result.stderr, expected, name)
    assert.doesNotMatch(result.stderr, /could not download/, name)
  }
  for (const source of [perArchitecture, commented]) {
    assert.deepEqual(violations(source.replace(`ssl_client=${oldVersion}`, 'ssl_client')).filter(({ stage }) => stage === '#apk-pins')
      .map(({ command }) => command.split('\n')[0]), ['apk package ssl_client must be pinned to a version'],
    'an unpinned package must fail with a pin-specific finding')
  }

  // Only the workflow test knows which packages and commands were reviewed.
  for (const [name, source] of [
    ['a package that no architecture pins', perArchitecture.replaceAll(/ ssl_client=\S+/g, '')],
    ['a changed order', perArchitecture.replace(/busybox=(\S+) busybox-binsh=(\S+)/g, 'busybox-binsh=$2 busybox=$1')],
    ['another command after the install', perArchitecture.replace('&& mkdir -p /etc/edgewatch ', '&& npm ci && mkdir -p /etc/edgewatch ')],
  ]) {
    assert.notEqual(source, perArchitecture, `${name} must change the fixture`)
    assert.ok(violations(source).length > 0, `the workflow test must refuse ${name}`)
  }
  assert.deepEqual(violations(singlePin(newVersion).replace(/\nRUN apk add --no-cache busybox=/, '\nARG TARGETARCH$&'))
    .map(({ command }) => command), ['unreviewed ARG declarations or values'], 'the runtime stage needs ARG TARGETARCH only for pins per architecture')
})

// Run the documented lines as Docker runs a RUN, with a stand-in for apk.
test('the documented pins per architecture install only the pins of the target architecture', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-apk-run-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  await writeFile(join(directory, 'apk'), '#!/bin/sh\nprintf "%s\\n" "$@"\n')
  await chmod(join(directory, 'apk'), 0o755)
  const { newVersion, oldVersion, busybox, lines } = busyboxSplit()
  const run = dockerfileInstructions(`${lines} zlib=1.0-r0\n`).find(({ name }) => name === 'RUN')
  const install = (TARGETARCH) => spawnSync('sh', ['-c', run.args], {
    encoding: 'utf8',
    env: { PATH: `${directory}:${process.env.PATH}`, ...(TARGETARCH === undefined ? {} : { TARGETARCH }) },
  })
  for (const [architecture, version] of [['amd64', newVersion], ['arm64', oldVersion]]) {
    const result = install(architecture)
    assert.equal(result.status, 0, result.stderr)
    assert.deepEqual(result.stdout.trim().split('\n'), ['add', '--no-cache', ...busybox(version), 'zlib=1.0-r0'])
  }
  for (const architecture of [undefined, '', 'riscv64']) {
    const result = install(architecture)
    assert.equal(result.status, 1, 'an unknown architecture must stop the build')
    assert.equal(result.stdout, '')
    assert.match(result.stderr, /^no apk pins for /)
  }
})

test('the apk pin check reads Dockerfiles as Docker does and fails closed on what it cannot read', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-apk-pins-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const mirror = await createAlpineMirror(t, '3.24', {
    x86_64: { main: ['zlib=1.0-r0'], community: [] },
    aarch64: { main: ['zlib=1.0-r0'], community: [] },
  })
  const check = async (name, lines, expectedStatus, expected, source = mirror) => {
    const path = join(directory, name)
    await writeFile(path, lines.join('\n') + '\n')
    const result = runApkPinCheck(source, path)
    assert.equal(result.status, expectedStatus, `${name}: ${result.stdout}${result.stderr}`)
    assert.match(result.stdout + result.stderr, expected, name)
  }

  // A stage inherits the branch of the stage it builds on. Docker drops
  // comment and blank lines inside a continued RUN and continues a line whose
  // backslash only blanks follow.
  await check('inherited', [
    'FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine3.24@sha256:' + 'a'.repeat(64) + ' AS build',
    'FROM build AS second',
    'RUN apk add --no-cache \\',
    '# a comment',
    '    zlib=1.0-r0 && echo done',
  ], 0, /^current: zlib=1\.0-r0 \(Alpine v3\.24\)$/m)
  await check('blank-after-backslash', [
    'FROM alpine:3.24.2',
    'RUN \\ ',
    '',
    '    apk add --no-cache zlib=0.9-r0 \\\t',
    '    && echo done',
  ], 1, /^stale: zlib=0\.9-r0 is no longer in the Alpine v3\.24 index/m)
  await check('unpinned', [
    'FROM alpine:3.24.2',
    'RUN apk add --no-cache zlib=1.0-r0 \\',
    '    new-package \\',
    '    && echo done',
  ], 2, /unpinned:2: apk package new-package must be pinned to a version/)
  // A stage inherits the platform of the stage it builds on, too.
  const architectureForm = [
    'ARG TARGETARCH',
    'RUN case "${TARGETARCH}" in \\',
    '# a comment',
    '      amd64) set -- zlib=1.0-r0 ;; \\',
    '      arm64) set -- zlib=0.9-r0 ;; \\',
    '      *) echo "no apk pins for ${TARGETARCH}" >&2; exit 1 ;; \\\t',
    '    esac \\',
    '    && apk add --no-cache "$@"',
  ]
  await check('per-architecture', ['FROM alpine:3.24.2 AS base', 'FROM base', ...architectureForm], 1,
    /^current: zlib=1\.0-r0 for x86_64 \(Alpine v3\.24\)\nstale: zlib=0\.9-r0 for aarch64 is no longer in the Alpine v3\.24 index; it lists\n {2}aarch64: zlib=1\.0-r0$/m)
  await check('per-architecture-build', ['FROM --platform=$BUILDPLATFORM alpine:3.24.2 AS base', 'FROM base', ...architectureForm], 2,
    /per-architecture-build:4: only a stage without --platform may pin apk packages per TARGETARCH/)
  await check('pinned-twice', [
    'FROM alpine:3.24.2',
    'RUN apk add --no-cache zlib=1.0-r0 zlib=0.9-r0',
  ], 2, /pinned-twice:2: apk package zlib is pinned more than once/)
  await check('repository-option', [
    'FROM alpine:3.24.2',
    'RUN apk add --no-cache --repository https://example.invalid zlib=1.0-r0',
  ], 2, /apk add option --repository is not supported/)
  await check('other-base', ['FROM debian:13', 'RUN apk add --no-cache zlib=1.0-r0'], 2,
    /cannot tell the Alpine branch of the stage that runs apk add/)
  await check('no-packages', ['FROM alpine:3.24.2', 'RUN echo nothing'], 2, /has no apk add package/)
  await check('other-branch', ['FROM alpine:3.23.4', 'RUN apk add --no-cache zlib=1.0-r0'], 2,
    /could not download file:\/\/.*\/v3\.23\/main\/x86_64\/APKINDEX\.tar\.gz/)
  await rm(join(mirror, 'v3.24', 'community', 'aarch64'), { recursive: true })
  await check('missing-index', ['FROM alpine:3.24.2', 'RUN apk add --no-cache zlib=1.0-r0'], 2,
    /could not download file:\/\/.*\/v3\.24\/community\/aarch64\/APKINDEX\.tar\.gz/)
  const http = spawnSync(apkPinCheck, [resolve(repositoryRoot, 'Dockerfile')], {
    encoding: 'utf8',
    env: { ...process.env, ALPINE_MIRROR: 'http://127.0.0.1:9' },
  })
  assert.equal(http.status, 2, 'the indexes must be read over HTTPS')
  assert.match(http.stderr, /Protocol "http" (?:not supported or )?disabled/, 'curl must refuse plain HTTP before it connects')
})

test('a daily workflow checks the apk pins and scans the published image', async (t) => {
  const scheduled = workflows.find(({ file }) => file === '.github/workflows/scheduled.yml')?.text
  assert.ok(scheduled, 'the scheduled checks workflow must exist')
  assert.match(scheduled, /^on:\n {2}schedule:\n {4}- cron: "\d+ \d+ \* \* \*"\n {2}workflow_dispatch:\n\n/m,
    'the checks must run daily and on demand, and never for untrusted pull request code')
  assert.deepEqual(permissionsOf(scheduled.slice(0, scheduled.indexOf('\njobs:\n')), 0), { contents: 'read' })
  const jobs = Object.fromEntries(jobsOf(scheduled).map(({ name, block }) => [name, block]))
  assert.deepEqual(Object.keys(jobs), ['apk-pins', 'go-suite', 'go-suite-clock-shift', 'published-image', 'release-source'])
  for (const [name, block] of Object.entries(jobs)) {
    assert.equal(permissionsOf(block, 4), null, `scheduled job ${name} must keep the read-only default`)
  }
  assert.match(jobs['apk-pins'], /^ {8}run: \.\/scripts\/check-apk-pins\.sh$/m)
  assert.match(scheduled, /^ {2}PUBLISHED_IMAGE: ghcr\.io\/crypt0rr\/edgewatch:latest$/m)

  // Run the scan step with a stand-in docker and scan script, as GitHub runs
  // it, so a broken step fails here rather than in the next scheduled run.
  const step = stepBlock(jobs['published-image'], 'Scan both platforms of the latest release')
  const shell = /^ {8}run: \|\n((?: {10}.*(?:\n|$))+)/m.exec(step)
  assert.ok(shell, 'the published image job must have a scan step')
  const scanStep = shell[1].split('\n').map((line) => line.slice(10)).join('\n')
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-scheduled-scan-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const fakeBin = join(directory, 'bin')
  await mkdir(fakeBin)
  await mkdir(join(directory, 'scripts'))
  await writeFile(join(fakeBin, 'docker'), [
    '#!/bin/sh',
    'case "$1 $2" in',
    '  "buildx imagetools") cat "$FAKE_INDEX" ;;',
    '  "pull "*) echo "pull $2" >> "$FAKE_LOG" ;;',
    '  "image inspect") echo v9.9.9 ;;',
    '  *) echo "unexpected docker $*" >&2; exit 1 ;;',
    'esac',
  ].join('\n') + '\n')
  await chmod(join(fakeBin, 'docker'), 0o755)
  await writeFile(join(directory, 'scripts', 'scan-image-vulnerabilities.sh'),
    '#!/bin/sh\necho "scan $1 $2 $GRYPE_DB_CACHE_DIR" >> "$FAKE_LOG"\n[ "$2" != "$FAKE_FAIL_PLATFORM" ]\n')
  await chmod(join(directory, 'scripts', 'scan-image-vulnerabilities.sh'), 0o755)
  const amd64 = `sha256:${'1'.repeat(64)}`
  const arm64 = `sha256:${'2'.repeat(64)}`
  const runScan = async (manifests, failPlatform = '') => {
    await writeFile(join(directory, 'index.json'), JSON.stringify({ manifests }))
    await rm(join(directory, 'log'), { force: true })
    const result = spawnSync('bash', ['-c', scanStep], {
      cwd: directory,
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${fakeBin}:${process.env.PATH}`,
        PUBLISHED_IMAGE: 'ghcr.io/crypt0rr/edgewatch:latest',
        RUNNER_TEMP: directory,
        FAKE_INDEX: join(directory, 'index.json'),
        FAKE_LOG: join(directory, 'log'),
        FAKE_FAIL_PLATFORM: failPlatform,
      },
    })
    const log = await readFile(join(directory, 'log'), 'utf8').catch(() => '')
    return { ...result, log }
  }
  const attestation = { digest: `sha256:${'3'.repeat(64)}`, platform: { os: 'unknown', architecture: 'unknown' } }
  const manifests = [
    { digest: amd64, platform: { os: 'linux', architecture: 'amd64' } },
    { digest: arm64, platform: { os: 'linux', architecture: 'arm64' } },
    attestation,
  ]
  const both = await runScan(manifests)
  assert.equal(both.status, 0, both.stderr)
  assert.equal(both.log, [
    `pull ghcr.io/crypt0rr/edgewatch@${amd64}`,
    `scan ghcr.io/crypt0rr/edgewatch@${amd64} linux/amd64 ${directory}/grype-db`,
    `pull ghcr.io/crypt0rr/edgewatch@${arm64}`,
    `scan ghcr.io/crypt0rr/edgewatch@${arm64} linux/arm64 ${directory}/grype-db`,
  ].join('\n') + '\n')
  assert.match(both.stdout, /^ghcr\.io\/crypt0rr\/edgewatch:latest is v9\.9\.9 for linux\/arm64$/m)

  const vulnerable = await runScan(manifests, 'linux/amd64')
  assert.equal(vulnerable.status, 1, 'a failed scan must fail the scheduled run')
  assert.match(vulnerable.log, /^scan \S+ linux\/arm64 /m, 'a failed amd64 scan must not skip the arm64 scan')

  const amd64Only = await runScan([{ digest: amd64, platform: { os: 'linux', architecture: 'amd64' } }, attestation])
  assert.equal(amd64Only.status, 1)
  assert.match(amd64Only.stderr, /ghcr\.io\/crypt0rr\/edgewatch:latest has no single linux\/arm64 manifest/)
})

test('the daily workflow runs the unsharded release Go suite with a 90-day clock canary', async (t) => {
  const scheduled = workflows.find(({ file }) => file === '.github/workflows/scheduled.yml')?.text
  assert.ok(scheduled, 'the scheduled checks workflow must exist')
  const job = jobsOf(scheduled).find(({ name }) => name === 'go-suite')?.block
  assert.ok(job, 'the scheduled workflow must run the unsharded Go suite')
  // The canary is its own job, so a failing unshifted suite cannot skip it.
  const canary = jobsOf(scheduled).find(({ name }) => name === 'go-suite-clock-shift')?.block
  assert.ok(canary, 'the scheduled workflow must run the 90-day clock canary as its own job')
  for (const [name, block] of [['go-suite', job], ['go-suite-clock-shift', canary]]) {
    assert.match(block, /^ {4}timeout-minutes: 60$/m, `${name} needs room for its 40-minute package timeout`)
    assert.doesNotMatch(block, /^ {4}(?:needs|if):/m, `${name} must not depend on another job`)
    assert.match(stepBlock(block, 'Check out source'), /^ {10}persist-credentials: false$/m)
    const setupGo = stepBlock(block, 'Set up Go')
    assert.match(setupGo, /^ {10}go-version-file: go\.mod$/m)
    assert.match(setupGo, /^ {10}cache: false$/m)
  }
  assert.deepEqual(stepsOf(job).map((step) => /^ {6}- name: (.*)$/m.exec(step)?.[1]), [
    'Check out source',
    'Set up Go',
    'Run the release Go suite',
  ])
  assert.deepEqual(stepsOf(canary).map((step) => /^ {6}- name: (.*)$/m.exec(step)?.[1]), [
    'Check out source',
    'Set up Go',
    'Prepare a 90-day Go clock overlay',
    'Run the release Go suite with a 90-day Go clock shift',
  ])
  assert.match(stepBlock(job, 'Run the release Go suite'), /^ {8}run: go test -race -timeout=40m -coverprofile=coverage\.out \.\/\.\.\.$/m)
  assert.match(stepBlock(canary, 'Prepare a 90-day Go clock overlay'), /python3 scripts\/go-clock-overlay\.py 90 "\$RUNNER_TEMP\/go-clock-overlay\.json"/)
  assert.match(stepBlock(canary, 'Run the release Go suite with a 90-day Go clock shift'),
    /go test -race -timeout=40m -coverprofile=coverage-clock-shift\.out -overlay "\$RUNNER_TEMP\/go-clock-overlay\.json" \.\/\.\.\./)

  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-go-clock-overlay-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const goroot = join(directory, 'goroot')
  const timeDirectory = join(goroot, 'src', 'time')
  const fakeBin = join(directory, 'bin')
  await mkdir(timeDirectory, { recursive: true })
  await mkdir(fakeBin)
  const sourcePath = join(timeDirectory, 'time.go')
  await writeFile(sourcePath, [
    'package time',
    'func Now() Time {',
    '\tsec, nsec, mono := runtimeNow()',
    '\tmono -= startNano',
    '\treturn Time{uint64(sec), mono, Local}',
    '}',
    '',
  ].join('\n'))
  const fakeGo = join(fakeBin, 'go')
  await writeFile(fakeGo, '#!/bin/sh\n[ "$1 $2" = "env GOROOT" ] || exit 2\nprintf "%s\\n" "$FAKE_GOROOT"\n')
  await chmod(fakeGo, 0o755)
  const overlayPath = join(directory, 'overlay.json')
  const result = spawnSync('python3', [resolve(repositoryRoot, 'scripts/go-clock-overlay.py'), '90', overlayPath], {
    encoding: 'utf8',
    env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH}`, FAKE_GOROOT: goroot },
  })
  assert.equal(result.status, 0, result.stderr)
  const overlay = JSON.parse(await readFile(overlayPath, 'utf8'))
  const shiftedSource = overlay.Replace[sourcePath]
  assert.ok(shiftedSource, 'the overlay must replace the Go time source')
  const shifted = await readFile(shiftedSource, 'utf8')
  assert.match(shifted, /runtimeNow\(\)\n\tsec \+= 90 \* 24 \* 60 \* 60\n\tmono -= startNano/,
    'the overlay must shift wall time while preserving the monotonic clock')
})

test('the daily workflow runs govulncheck on the latest release with the Go it was built with', async (t) => {
  const scheduled = workflows.find(({ file }) => file === '.github/workflows/scheduled.yml')?.text
  assert.ok(scheduled, 'the scheduled checks workflow must exist')
  const job = jobsOf(scheduled).find(({ name }) => name === 'release-source')?.block
  assert.ok(job, 'the scheduled workflow must check the latest release')
  assert.deepEqual(stepsOf(job).map((step) => /^ {6}- name: (.*)$/m.exec(step)?.[1]), [
    'Find the latest release',
    'Check out the release',
    'Set up the Go version the release was built with',
    'Run govulncheck on the release',
  ])
  assert.match(stepBlock(job, 'Check out the release'), /^ {10}ref: refs\/tags\/\$\{\{ steps\.release\.outputs\.tag \}\}$/m)
  const setupGo = stepBlock(job, 'Set up the Go version the release was built with')
  assert.match(setupGo, /^ {10}go-version-file: go\.mod$/m)
  assert.match(setupGo, /^ {10}cache: false$/m)
  assert.match(stepBlock(job, 'Run govulncheck on the release'), /^ {8}run: make vulncheck$/m)
  // The job reports the release's toolchain only while the release builds
  // with the Go in go.mod and govulncheck keeps the Go it was started with.
  const releaseSetups = stepsOf(workflow).filter((step) => /uses: actions\/setup-go@/.test(step))
  assert.ok(releaseSetups.length > 0, 'the release must set up Go')
  for (const step of releaseSetups) {
    assert.match(step, /^ {10}go-version-file: go\.mod$/m)
    assert.doesNotMatch(step, /^ {10}go-version:/m)
  }
  assert.match(makefile, /^vulncheck:\n\tGOTOOLCHAIN="\$\$\(go env GOVERSION\)" go run golang\.org\/x\/vuln\/cmd\/govulncheck@/m)

  // Run the lookup step with a stand-in gh, as GitHub runs it.
  const find = stepBlock(job, 'Find the latest release')
  assert.match(find, /^ {8}id: release$/m)
  assert.match(find, /^ {10}GH_TOKEN: \$\{\{ github\.token \}\}$/m)
  const shell = /^ {8}run: \|\n((?: {10}.*(?:\n|$))+)/m.exec(find)
  assert.ok(shell, 'the lookup step must run a script')
  const findStep = shell[1].split('\n').map((line) => line.slice(10)).join('\n')
  const directory = await mkdtemp(join(tmpdir(), 'edgewatch-scheduled-release-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const fakeBin = join(directory, 'bin')
  await mkdir(fakeBin)
  await writeFile(join(fakeBin, 'gh'), '#!/bin/sh\necho "$*" > "$FAKE_ARGS"\n[ -z "$FAKE_FAIL" ] || exit 1\nprintf "%s\\n" "$FAKE_TAG"\n')
  await chmod(join(fakeBin, 'gh'), 0o755)
  const runFind = async (tag, fail = '') => {
    const output = join(directory, 'output')
    await writeFile(output, '')
    const result = spawnSync('bash', ['-c', findStep], {
      cwd: directory,
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${fakeBin}:${process.env.PATH}`,
        GITHUB_REPOSITORY: 'crypt0rr/EdgeWatch',
        GITHUB_OUTPUT: output,
        FAKE_ARGS: join(directory, 'args'),
        FAKE_TAG: tag,
        FAKE_FAIL: fail,
      },
    })
    return { ...result, output: await readFile(output, 'utf8') }
  }
  const latest = await runFind('v0.42.1')
  assert.equal(latest.status, 0, latest.stderr)
  assert.equal(latest.output, 'tag=v0.42.1\n')
  assert.equal(await readFile(join(directory, 'args'), 'utf8'), 'api repos/crypt0rr/EdgeWatch/releases/latest --jq .tag_name\n')
  for (const tag of ['', 'main', 'v1.2.3-rc.1', 'v1.2.3\nother=1', '../v1.2.3']) {
    const unexpected = await runFind(tag)
    assert.equal(unexpected.status, 1, `tag ${JSON.stringify(tag)} must fail the lookup`)
    assert.equal(unexpected.output, '', `tag ${JSON.stringify(tag)} must not reach the checkout`)
  }
  const failed = await runFind('v0.42.1', '1')
  assert.notEqual(failed.status, 0, 'a failed lookup must fail the job')
  assert.equal(failed.output, '')
})

test('the Naabu license notice matches the Dockerfile release and immutable commit', () => {
  assertNaabuNoticeMatches(dockerfile, thirdPartyLicenses)

  const newVersion = 'v9.8.7'
  const newCommit = '0123456789abcdef0123456789abcdef01234567'
  const oldVersion = dockerfileArg('NAABU_VERSION')
  const oldCommit = dockerfileArg('NAABU_COMMIT')
  const bumpedDockerfile = dockerfile
    .replace(`ARG NAABU_VERSION=${oldVersion}`, `ARG NAABU_VERSION=${newVersion}`)
    .replace(`ARG NAABU_COMMIT=${oldCommit}`, `ARG NAABU_COMMIT=${newCommit}`)
  assert.notEqual(bumpedDockerfile, dockerfile, 'the drift fixture must change both Dockerfile Naabu inputs')
  assert.throws(() => assertNaabuNoticeMatches(bumpedDockerfile, thirdPartyLicenses), /notice release version must match Dockerfile NAABU_VERSION/)
  const changedCommit = dockerfile.replace(`ARG NAABU_COMMIT=${oldCommit}`, `ARG NAABU_COMMIT=${newCommit}`)
  assert.throws(() => assertNaabuNoticeMatches(changedCommit, thirdPartyLicenses), /notice commit must match Dockerfile NAABU_COMMIT/)
  const updatedNotice = thirdPartyLicenses.replaceAll(oldVersion, newVersion).replace(oldCommit, newCommit)
  assert.doesNotThrow(() => assertNaabuNoticeMatches(bumpedDockerfile, updatedNotice))
})

test('the release manifest GoReleaser version follows the pinned release workflow tool', () => {
  const configuredVersions = [...workflowHeader.matchAll(/^  GORELEASER_VERSION: (v[0-9]+\.[0-9]+\.[0-9]+)\s*$/gm)].map((match) => match[1])
  assert.equal(configuredVersions.length, 1, 'release workflow must define one canonical GoReleaser version')
  const [version] = configuredVersions
  const actionSteps = stepsOf(jobBlock('verify')).filter((step) => /uses: goreleaser\/goreleaser-action@/.test(step))
  assert.ok(actionSteps.length > 0, 'release verification must install GoReleaser')
  for (const step of actionSteps) {
    assert.match(step, /^ {10}version: \$\{\{ env\.GORELEASER_VERSION \}\}$/m, 'the executed tool must use the canonical workflow pin')
  }
  assert.deepEqual(renovateDependencies('.github/workflows/release.yml', workflow).filter((entry) => entry.depName === 'goreleaser'), [
    { datasource: 'github-releases', depName: 'goreleaser', currentValue: version, currentDigest: undefined },
  ])
  assert.match(releaseManifestScript, /release_workflow=.*\.github\/workflows\/release\.yml/)
  assert.match(releaseManifestScript, /"\$release_workflow"/)
  assert.match(releaseManifestScript, /GORELEASER_VERSION=.*does not match \.github\/workflows\/release\.yml pin/)
  assert.doesNotMatch(releaseManifestScript, /GORELEASER_VERSION:-v[0-9]/, 'the manifest must not silently fall back to a stale version')
})

// verify runs on every v* tag, so it must refuse a tag on a commit that never
// reached main, and nothing is staged before CI has passed for the commit
// (#1332).
test('the release refuses a tagged commit that is not on main or has no passing CI run', () => {
  const verify = jobBlock('verify')
  assert.match(stepBlock(verify, 'Check out source'), /^ {10}fetch-depth: 0$/m)
  const onMain = stepBlock(verify, 'Require the tagged commit to be on main')
  assert.match(onMain, /git rev-parse --verify --quiet refs\/remotes\/origin\/main/)
  assert.match(onMain, /if ! git merge-base --is-ancestor "\$GITHUB_SHA" refs\/remotes\/origin\/main; then/)
  assert.ok(verify.indexOf(onMain) < verify.indexOf('      - name: Set up Go'), 'the main check runs before anything is built')

  const ciStatus = jobBlock('ci-status')
  assert.deepEqual(permissionsOf(ciStatus, 4), { actions: 'read' })
  assert.match(ciStatus, /actions\/workflows\/ci\.yml\/runs\?head_sha=\$GITHUB_SHA/)
  assert.match(ciStatus, /select\(\.event == "push" or \.event == "workflow_dispatch"\)/)
  assert.match(ciStatus, /\$2 == "completed" && \$3 == "success"/)
  assert.match(ciStatus, /gh workflow run ci\.yml --ref \$GITHUB_REF_NAME/)
  for (const name of ['binaries', 'image']) {
    assert.ok(needsOf(jobBlock(name)).includes('ci-status'), `${name} must wait for CI`)
  }
  // The runs that ci-status accepts exist only while CI runs on pushes to
  // main and by hand.
  assert.match(ciWorkflow, /^name: CI\n/)
  assert.match(ciWorkflow, /^on:\n {2}push:\n {4}branches: \[main\]\n/m)
  assert.match(ciWorkflow, /^ {2}workflow_dispatch:$/m)
})

test('an ARM64 runner runs the ARM64 candidate and archive before publication', () => {
  const arm = jobBlock('smoke-arm64')
  const ciArm = ciJobBlock('arm64-sandbox')
  const runner = (job) => /^ {4}runs-on: (\S+)$/m.exec(job)?.[1]
  assert.match(runner(arm) ?? '', /-arm$/)
  assert.equal(runner(arm), runner(ciArm), 'the release and CI use the same ARM64 runner')
  assert.deepEqual(needsOf(arm), ['verify', 'image'])
  assert.deepEqual(writeScopes(permissionsOf(arm, 4)), [])
  const archive = stepBlock(arm, 'Run the ARM64 release archive natively')
  assert.match(archive, /archives=\(dist\/\*_linux_arm64\.tar\.gz\)/)
  assert.match(archive, /test "\$\("\$binary" version\)" = "EdgeWatch \$\{GITHUB_REF_NAME#v\}"/)
  const pull = stepBlock(arm, 'Pull and inspect the ARM64 candidate image')
  assert.match(pull, /docker pull --platform linux\/arm64 "\$image"/)
  assert.match(pull, /= aarch64$/m)
  // CI runs each check on its own ARM64 image, so a check that the runner
  // cannot pass fails CI before it can fail a release.
  for (const [check, ciCheck] of [
    ['bash ./scripts/test-prebuilt-image.sh "$IMAGE" linux/arm64 "${GITHUB_REF_NAME#v}"', 'bash ./scripts/test-prebuilt-image.sh edgewatch:arm64 linux/arm64 v0.0.0-ci'],
    ['./scripts/verify-container-runtime.sh "$IMAGE"', './scripts/verify-container-runtime.sh edgewatch:arm64'],
    ['./scripts/verify-scanner-sandbox.sh "$IMAGE"', './scripts/verify-scanner-sandbox.sh edgewatch:arm64'],
    ['./scripts/verify-compose-deployment.sh "$IMAGE"', './scripts/verify-compose-deployment.sh edgewatch:arm64'],
  ]) {
    assert.ok(arm.includes(`run: ${check}\n`), `smoke-arm64 must run ${check}`)
    assert.ok(ciArm.includes(`run: ${ciCheck}\n`), `arm64-sandbox must run ${ciCheck}`)
  }
})

test('the image is scanned for known vulnerabilities in CI and before publication', () => {
  const ciScan = stepBlock(ciJobBlock('container'), 'Scan images for known vulnerabilities')
  assert.match(ciScan, /scan-image-vulnerabilities\.sh edgewatch:prebuilt-amd64 linux\/amd64/)
  assert.match(ciScan, /scan-image-vulnerabilities\.sh edgewatch:prebuilt-arm64 linux\/arm64/)

  const scan = jobBlock('scan')
  assert.deepEqual(needsOf(scan), ['image'])
  assert.deepEqual(writeScopes(permissionsOf(scan, 4)), [])
  const step = stepBlock(scan, 'Scan both platforms of the candidate')
  assert.match(step, /for platform in linux\/amd64 linux\/arm64; do/)
  // Each platform is pulled and scanned by its own manifest digest: pulling
  // the index digest a second time for another platform fails.
  assert.match(step, /docker buildx imagetools inspect --raw "\$CANDIDATE"/)
  assert.match(step, /platform_image="\$REGISTRY_IMAGE@\$platform_digest"/)
  assert.match(step, /docker pull "\$platform_image"/)
  assert.doesNotMatch(step, /docker pull --platform "\$platform" "\$CANDIDATE"/)
  assert.match(step, /\.\/scripts\/scan-image-vulnerabilities\.sh "\$platform_image" "\$platform" \|\| status=1/)

  // govulncheck reads the symbols of the bundled Naabu, and Grype fails on a
  // fixed vulnerability of high or critical severity in the Alpine packages.
  assert.match(scanScript, /docker cp "\$container:\/usr\/local\/bin\/naabu" "\$workdir\/naabu"/)
  assert.match(scanScript, /govulncheck@\$\{govulncheck_version\}" \\\n\s+-mode=binary -format json "\$workdir\/naabu"/)
  assert.match(scanScript, /--cap-drop ALL/)
  assert.match(scanScript, /--volume "\$workdir\/rootfs:\/image:ro"/)
  assert.match(scanScript, /"\$grype_image" --config \/etc\/grype\.yaml --only-fixed --fail-on high /)
  for (const line of naabuAllowlist.split('\n')) {
    if (line === '' || line.startsWith('#')) continue
    assert.match(line, /^GO-\d{4}-\d{4,} \S.*$/, `allowlist entries name an OSV ID and the reason: ${line}`)
  }
  // The triage records describe the Naabu build the image ships.
  const allowlistNaabuVersions = [...naabuAllowlist.matchAll(/\bNaabu (v\d+\.\d+\.\d+)\b/g)].map((match) => match[1])
  assert.ok(allowlistNaabuVersions.length > 0, 'the Naabu allowlist must name the Naabu build it triages')
  for (const version of allowlistNaabuVersions) {
    assert.equal(version, dockerfileArg('NAABU_VERSION'), 'the Naabu allowlist must name the Dockerfile NAABU_VERSION')
  }
  // Grype ignores Go modules only because govulncheck checks the binaries.
  assert.match(grypeConfig, /^ {2}- package:\n {6}type: go-module\n/m)
  assert.doesNotMatch(grypeConfig, /^\s*(?:fail-on-severity|only-fixed|only-notfixed|ignore-wontfix|exclude):/m)
})

test('the release smoke starts the bundled compose.yaml with both sandboxes enforced', () => {
  const smoke = jobBlock('smoke')
  assert.match(stepBlock(smoke, 'Verify disposable Compose deployment'), /run: \.\/scripts\/verify-compose-deployment\.sh "\$IMAGE"$/m)
  assert.doesNotMatch(smoke, /services:|cap_add/, 'smoke must not write a Compose file of its own')
  assert.match(stepBlock(ciJobBlock('container'), 'Verify Compose deployment'), /verify-compose-deployment\.sh edgewatch:prebuilt-amd64/)

  assert.match(composeScript, /-f "\$repository\/compose\.yaml" -f "\$project_dir\/compose\.override\.yaml"\)/)
  const override = /cat > "\$project_dir\/compose\.override\.yaml" <<EOF\n([\s\S]*?)\nEOF\n/.exec(composeScript)?.[1]
  assert.equal(override, 'services:\n  edgewatch:\n    image: ${image}\n    container_name: ${project}', 'the override replaces only the image and container name')
  assert.match(composeScript, /^"\$\{compose\[@\]\}" config$/m)
  assert.match(composeScript, /\[\[ "\$health" == healthy \]\]/)
  assert.match(composeScript, /for sandbox in scanner_sandbox notification_sandbox; do/)
  assert.match(composeScript, /\[\[ "\$state" == enforced \]\]/)
})

test('smoke compares the published manifest with a frontend rebuilt without write scopes', () => {
  const rebuild = jobBlock('frontend-rebuild')
  assert.deepEqual(permissionsOf(rebuild, 4), { contents: 'read' })
  assert.match(stepBlock(rebuild, 'Rebuild frontend'), /run: npm ci && npm run build$/m)
  const upload = stepBlock(rebuild, 'Upload rebuilt frontend')
  assert.match(upload, /name: release-frontend-rebuild$/m)
  assert.match(upload, /path: internal\/webui\/dist$/m)

  const smoke = jobBlock('smoke')
  const download = stepBlock(smoke, 'Download rebuilt frontend for manifest verification')
  assert.match(download, /name: release-frontend-rebuild\n\s+path: rebuilt-frontend$/m)
  const archives = stepBlock(smoke, 'Verify release archive versions')
  assert.match(archives, /FRONTEND_DIST: rebuilt-frontend$/m)
  assert.match(archives, /\.\/scripts\/verify-release-artifacts\.sh "\$archive_dir" "\$archive_dir\/release-manifest\.json"/)
  assert.ok(smoke.indexOf(download) < smoke.indexOf(archives))
})
