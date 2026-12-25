import http from 'node:http';
import {readFile,stat} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {dirname,join,resolve,extname,sep} from 'node:path';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const paths=new Set(['/','/index.html','/src/styles.css','/src/app.mjs','/src/engine.mjs','/src/ingest.mjs','/src/techniques.mjs','/data/demo.json','/data/recorded-lanl.json']);
const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8'};
const port=Number(process.env.PORT||4173);if(!Number.isInteger(port)||port<1||port>65535) throw Error('Invalid PORT');
const server=http.createServer(async(req,res)=>{try{
 if(req.method!=='GET'&&req.method!=='HEAD'){res.writeHead(405,{Allow:'GET, HEAD'});return res.end('Method not allowed');}
 const path=decodeURIComponent(new URL(req.url,'http://127.0.0.1').pathname);
 if(!paths.has(path)){res.writeHead(404);return res.end('Not found');}
 const file=join(root,path==='/'?'index.html':path.slice(1));if(!file.startsWith(root+sep))throw Error('path');
 const meta=await stat(file);if(!meta.isFile())throw Error('file');
 res.writeHead(200,{'Content-Type':types[extname(file)],'Content-Length':meta.size,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'});
 res.end(req.method==='HEAD'?undefined:await readFile(file));
 } catch {if(!res.headersSent)res.writeHead(404);res.end();}});
server.on('error',e=>{console.error('Could not start TraceSOC: '+e.message);process.exitCode=1;});
server.listen(port,'127.0.0.1',()=>console.log('TraceSOC is available locally: http://127.0.0.1:'+port+'   (Ctrl+C to stop)'));