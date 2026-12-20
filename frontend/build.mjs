import { build } from 'esbuild'
import { compile } from '@vue/compiler-dom'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
process.chdir(fileURLToPath(new URL('.', import.meta.url)))
const license = await readFile('node_modules/vue/LICENSE','utf8')
const output = '../internal/panel/static/panel.js'
const result = await build({
  absWorkingDir: process.cwd(), entryPoints: ['ui.js'], bundle: true, format: 'iife', globalName: 'RouterPanel',
  target: 'es2020', minify: true, charset: 'utf8', write: false,
  banner: { js: '/*! Vue 3.5.46\n' + license + '*/' },
  define: { 'process.env.NODE_ENV': '"production"', __VUE_OPTIONS_API__: 'false',
    __VUE_PROD_DEVTOOLS__: 'false', __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: 'false' },
  plugins: [{
    name: 'vue-templates',
    setup(builder) {
      builder.onLoad({filter: /\.html$/}, async ({path}) => ({
        contents: compile(await readFile(path,'utf8'), {
          mode: 'module', prefixIdentifiers: true, cacheHandlers: true, filename: path
        }).code, loader: 'js'
      }))
    }
  }]
})
const code = result.outputFiles[0].text
if (process.argv.includes('--check')) {
  if (await readFile(output,'utf8') !== code) throw Error('Run npm run build in frontend/')
} else {
  const { writeFile } = await import('node:fs/promises')
  await writeFile(output,code)
}
