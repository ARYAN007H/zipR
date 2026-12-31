const $=s=>document.querySelector(s),still=matchMedia('(prefers-reduced-motion:reduce)').matches;
const c=$('#c'),x=c.getContext('2d'),hero=$('#hero');let W,H,p=0,drag=null;
function size(){const d=devicePixelRatio||1;W=c.clientWidth;H=c.clientHeight;c.width=W*d;c.height=H*d;x.setTransform(d,0,0,d,0,0);draw()}
function draw(){
const py=H*(.16+2.9*p*p),sp=W*Math.min(1.1,p*1.7),off=y=>y<py?sp*Math.pow((py-y)/py,1.6):0;
x.clearRect(0,0,W,H);
for(const s of[-1,1]){
const edge=new Path2D;edge.moveTo(W/2+s*W*2,-20);for(let y=-20;y<=H+20;y+=10)edge.lineTo(W/2+s*off(y),y);edge.lineTo(W/2+s*W*2,H+20);edge.closePath();
x.save();x.clip(edge);x.fillStyle='#26398c';x.fillRect(0,0,W,H);
x.strokeStyle='#ffffff14';for(let i=-H;i<W;i+=9){x.beginPath();x.moveTo(i,0);x.lineTo(i+H,H);x.stroke()}
const m=s*sp*.35;x.beginPath();x.rect(s<0?W/2+m-2*W:W/2+m,0,2*W,H);x.clip();x.fillStyle='#f1f3ff';x.textAlign='center';x.font=`800 ${Math.min(W*.4,H*.5)}px 'Bricolage Grotesque',sans-serif`;x.fillText('zipR',W/2+m,H*.57);
x.font=`500 ${Math.max(16,Math.min(28,W*.025))}px 'Bricolage Grotesque',sans-serif`;x.fillText('Archives, opened in parallel.',W/2+m,H*.72);x.restore();
for(let y=s<0?0:9;y<H;y+=18){const X=W/2+s*off(y);x.fillStyle='#e8b55a';x.beginPath();x.roundRect(X-(s<0?13:-1)-(y<py?0:-s*5),y,12,10,3);x.fill()}
x.setLineDash([9,7]);x.strokeStyle='#e8b55a';x.lineWidth=2;x.beginPath();for(let y=0;y<=H;y+=10)x.lineTo(W/2+s*(off(y)+26),y);x.stroke();x.setLineDash([]);x.lineWidth=1}
if(py<H+40){const sw=still?0:Math.sin(scrollY/60)*.18;x.save();x.translate(W/2,py);x.fillStyle='#e8b55a';x.beginPath();x.roundRect(-22,-18,44,36,10);x.fill();x.rotate(sw);x.strokeStyle='#e9654a';x.lineWidth=12;x.beginPath();x.roundRect(-18,20,36,72,18);x.stroke();x.restore()}
c.style.pointerEvents=p>.9?'none':'auto';$('#cue').hidden=p>.5}
addEventListener('resize',size);size();document.fonts.load("800 100px 'Bricolage Grotesque'").then(draw,draw);
c.onpointerdown=e=>{if(e.pointerType=='mouse'){drag=e.clientY;c.setPointerCapture(e.pointerId)}};
c.onpointermove=e=>{if(drag!==null){scrollBy({top:(e.clientY-drag)*4,behavior:'instant'});drag=e.clientY}};
c.onpointerup=c.onpointercancel=()=>drag=null;
$('#cue').onclick=()=>scrollTo({top:hero.offsetHeight-H,behavior:still?'instant':'smooth'});

const Z='7-Zip 26.00',B=[
['Extract .zip',.050,.425,8.57,Z,'400 Deflate files, 293.1 MiB raw. Both verified cleanly.'],
['Pack .zip',.078,1.522,19.48,Z,'3,000 files, 155.3 MiB. zipR uses Deflate level 6; 7-Zip runs with -mmt=on at its default level. Output sizes were not compared.'],
['1 GiB .zip',.591,3.298,5.58,Z,'16 × 64 MiB Deflate shards (1,732.3 vs 310.5 MiB/s).'],
['1 GiB .tar',.145,.338,2.33,Z,'16 × 64 MiB POSIX TAR shards (7,069.7 vs 3,029.4 MiB/s). No decompression involved.'],
['Solid tail seek',.0021,1.9822,925.04,Z,'Compares two formats: .zipr jumps directly by its O(1) tail index, while 7-Zip decodes a single-block solid .7z (-ms=4g) to reach the last file. Warm cache.'],
['RAR5',.037,.158,4.32,'unrar 7.20','300 compressed RAR5 (-ma5 -m3) files, 210.2 MiB raw.'],
['.tar.gz',.082,.186,2.26,'GNU tar','1,500 files, 258.7 MiB raw POSIX tarball (single-stream gzip).'],
['Nested zip',.473,10.623,22.47,Z,'5,000 zips inside one outer zip (10,000 leaf files). The benchmark script invokes 7z once per inner zip, so process startup is included in its time; zipR runs once in memory.'],
['Preview a file',.002,.056,28.10,Z,'Single file decoded from a 2,000-file archive: indexed .zipr vs solid .7z.'],
['Pack .zipr vs .7z',.076,.569,7.54,Z,'Honest tradeoff: on this repetitive 50%-dedup corpus, .7z produces a much smaller file (31.2 KiB vs .zipr 204.8 KiB with Zstd).'],
['Extract .zipr vs .7z',.028,.143,5.07,Z,'Different formats and codecs: 2,000 files, 85.7 MiB raw, BLAKE3 verified.'],
['TAR zero-copy',.042,.101,2.42,Z,'3,000 files, 155.3 MiB POSIX TAR extracted via mmap.']];
let cur=0,raf,seen=false;
function race(){cancelAnimationFrame(raf);const[,z,s,sp,bl,note]=B[cur];
$('#bl').textContent=bl;$('#bs').textContent=bl.startsWith('unrar')?'rar':bl.startsWith('GNU')?'tar':'7z';
$('#win').textContent='';$('#note').textContent=note;
const T=2600,t0=performance.now(),dec=v=>Math.max(3,(String(v).split('.')[1]||'').length);
const step=n=>{const el=still?s:Math.max(0,Math.min(1,(n-t0)/T))*s;
for(const[id,t]of[['z',z],['s',s]]){const q=Math.min(1,el/t),b=$('#b'+id);
b.style.left=`calc(${q*100}% - ${q*64}px)`;b.parentNode.style.setProperty('--q',q);
$('#t'+id).textContent=(q*t).toFixed(dec(t))+' s'}
if(el<s)raf=requestAnimationFrame(step);else $('#win').textContent=sp+'× faster'};
raf=requestAnimationFrame(step)}
$('#again').onclick=race;
B.forEach((b,i)=>{const e=document.createElement('button');e.textContent=b[0];e.setAttribute('aria-pressed',i==0);e.onclick=()=>{cur=i;[...$('#tabs').children].forEach((n,j)=>n.setAttribute('aria-pressed',i==j));e.scrollIntoView({inline:'nearest',block:'nearest'});race()};$('#tabs').append(e)});
new IntersectionObserver(([e])=>{if(e.isIntersecting&&!seen){seen=true;race()}},{threshold:.5}).observe($('#bs'));

const pile=$('#pile');
for(const[f,rw]of[["Zipr",1],["7z",1],["Zip",1],["Tar",1],["Xz",1],["Lzma",0],["Gzip",1],["Bzip2",1],["Zstd",1],["Brotli",1],["Lz4",1],["CompressZ",0],["Base64",0],["Split",0],["Rar4",0],["Rar5",0],["Wim",0],["Cab",0],["Chm",0],["MsiCom",0],["Nsis",0],["Ar",0],["Deb",0],["Rpm",0],["Cpio",0],["Arj",0],["Lzh",0],["Xar",0],["Dmg",0],["Mslz",0],["Ihex",0],["Swf",0],["Flv",0],["Sparse",0],["Elf",0],["Pe",0],["MachO",0],["Mub",0],["Iso",0],["Udf",0],["Gpt",0],["Mbr",0],["Apm",0],["Fat",0],["Ntfs",0],["Ext",0],["Hfs",0],["Apfs",0],["SquashFs",0],["CramFs",0],["Vhd",0],["Vhdx",0],["Vdi",0],["Vmdk",0],["Qcow2",0],["Uefi",0],["Avb",0],["Lvm",0],["Lp",0]]){
const s=document.createElement('span');s.textContent=f;if(rw)s.className='rw';pile.append(s)}
function layoutPile(){const on=pile.classList.contains('zip'),cx=pile.clientWidth/2,cy=pile.clientHeight/2;
[...pile.children].forEach((s,i)=>{s.style.transitionDelay=on?i*8+'ms':'0ms';
s.style.transform=on?`translate(${cx-s.offsetLeft-s.offsetWidth/2}px,${cy-s.offsetTop-s.offsetHeight/2}px) rotate(${(i%7-3)*3}deg)`:''})}
$('#zb').onclick=e=>{const on=pile.classList.toggle('zip');layoutPile();e.target.textContent=on?'Extract them':'Compress them'};
addEventListener('resize',()=>{if(pile.classList.contains('zip'))layoutPile()});

const INST={unix:{cmd:'curl -fsSL https://raw.githubusercontent.com/ARYAN007H/zipR/main/install.sh | sh',note:'Linux x86_64 & macOS arm64 · SHA-256 verified · installs CLI + GUI'},win:{cmd:'irm https://raw.githubusercontent.com/ARYAN007H/zipR/main/packaging/windows/install.ps1 | iex',note:'Windows x86_64 · SHA-256 verified · zero UAC · installs CLI + GUI'}};
document.querySelectorAll('.inst-tabs [role=tab]').forEach(t=>t.onclick=()=>{const k=t.dataset.os;document.querySelectorAll('.inst-tabs [role=tab]').forEach(b=>b.setAttribute('aria-selected',b===t));$('#icmd').textContent=INST[k].cmd;$('#inote').textContent=INST[k].note});
const icopy=$('#icopy');icopy.onclick=()=>{const cmd=$('#icmd').textContent,ok=()=>{icopy.textContent='Copied';setTimeout(()=>icopy.textContent='Copy',1300)},fb=()=>{try{const t=document.createElement('textarea');t.value=cmd;t.style.position='fixed';t.style.opacity='0';document.body.append(t);t.select();const s=document.execCommand('copy');t.remove();s?ok():(icopy.textContent='Select')}catch{icopy.textContent='Select'}};navigator.clipboard&&isSecureContext?navigator.clipboard.writeText(cmd).then(ok,fb):fb()};
for(const[a,d]of[['zipr x archive.zip','Extract here'],['zipr x archive.rar -o ./out','Extract to a folder'],['zipr a ./folder backup.zip','Pack; format follows the extension'],['zipr l archive.7z','List what’s inside'],['zipr t archive.zip','Verify without writing to disk'],['zipr p backup.zipr path/to/file.txt','Preview one file'],['zipr setup','Register file associations, context menu & PATH'],['zipr b','Benchmark codecs on your machine']]){
const e=document.createElement('button');e.className='cmd';e.innerHTML=`<code>${a}</code><span>${d}</span>`;e.onclick=()=>{const ok=()=>{e.lastChild.textContent='Copied';setTimeout(()=>e.lastChild.textContent=d,1200)},fb=()=>{try{const t=document.createElement('textarea');t.value=a;t.style.position='fixed';t.style.opacity='0';document.body.append(t);t.select();const s=document.execCommand('copy');t.remove();s?ok():(e.lastChild.textContent='Select to copy')}catch{e.lastChild.textContent='Select to copy'}};navigator.clipboard&&isSecureContext?navigator.clipboard.writeText(a).then(ok,fb):fb()};$('#cmds').append(e)}
const REL='https://github.com/ARYAN007H/zipR/releases/download/v0.2.1';
for(const[n,f]of[['Linux (.deb)','zipr_0.2.1_amd64.deb'],['macOS (.dmg)','zipR-0.2.1-arm64.dmg'],['Windows (.exe)','zipR-0.2.1-x64-setup.exe']])$('#dls').insertAdjacentHTML('beforeend',`<a class="dl" href="${REL}/${f}"><span>${n}</span><span aria-hidden="true">↓</span></a>`);
$('#dl-zips').innerHTML='<span>Portable .zip:</span>'+[['Linux x86_64','zipr-x86_64-unknown-linux-gnu.zip'],['macOS arm64','zipr-aarch64-apple-darwin.zip'],['Windows x86_64','zipr-x86_64-pc-windows-msvc.zip']].map(([n,f])=>`<a href="${REL}/${f}">${n} ↓</a>`).join('');

function fx(){const r=document.documentElement;r.style.setProperty('--p',Math.min(1,Math.max(0,scrollY/Math.max(1,r.scrollHeight-innerHeight))))}
addEventListener('scroll',fx,{passive:true});fx();
const bed=$('#bed'),ram=$('#ram'),blk=$('#blk'),fmt=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';let job=0;
async function crush(f){if(!f)return;const me=++job,out=$('#out');if(!f.size){out.textContent='That file is empty. Try another.';return}
ram.style.height='30px';blk.style.height='240px';blk.style.width='56%';blk.textContent=f.name;out.textContent='Pressing…';
try{let n=0;const rd=f.stream().pipeThrough(new CompressionStream('deflate')).getReader();for(let c;!(c=await rd.read()).done;)n+=c.value.length;
if(me!==job)return;const r=Math.min(1,n/f.size),ht=Math.max(48,240*r);blk.style.height=ht+'px';blk.style.width=56+(1-r)*24+'%';ram.style.height=322-ht+'px';
bed.classList.remove('hit');void bed.offsetWidth;bed.classList.add('hit');
setTimeout(()=>{if(me!==job)return;out.textContent=`${fmt(f.size)} → ${fmt(n)}. `+(r>.95?'Already packed tight, it barely budged.':Math.round((1-r)*100)+'% smaller.')},900)}
catch{out.textContent='Couldn’t compress that here. Try another file or a newer browser.'}}
$('#pick').onclick=()=>$('#file').click();$('#file').onchange=e=>{crush(e.target.files[0]);e.target.value=''};
$('#self').onclick=()=>crush(new File([document.documentElement.outerHTML],'this-page.html'));
bed.ondragover=e=>e.preventDefault();bed.ondrop=e=>{e.preventDefault();crush(e.dataTransfer.files[0])};
const box=$('#crates');let on=0,vis=false,hold=false;
const sync=()=>box.classList.toggle('auto',vis&&!hold),pick=i=>{on=i;[...box.children].forEach((k,j)=>k.setAttribute('aria-pressed',j==i))};
[['core','Memory-mapped reading, parallel extraction, path safety and OS integration.','mmap,BombGuard,OS setup'],['codecs','Compression, hashing and encryption.','zlib-rs,Zstd,LZ4,BLAKE3,Argon2id'],['format','The native .zipr container.','chunk index,dedup,O(1) directory'],['rar','A clean-room RAR reader.','RAR4,RAR5,extract only'],['formats','Detection and containers for 59 formats.','ZIP,7z,TAR,ISO,MSI'],['cli','Everything from your terminal.','setup,extract,pack,verify,bench'],['app','The desktop workbench.','GPUI,context menu,Ctrl K']].forEach(([n,d,t],i)=>{const b=document.createElement('button');
b.innerHTML=`<i aria-hidden="true">zipr-${n}</i><span class="body"><b>zipr-${n}</b><span class="d">${d}</span><span class="t">${t.split(',').map(s=>`<em>${s}</em>`).join('')}</span></span><u></u>`;
b.setAttribute('aria-pressed',i==0);b.onclick=b.onfocus=()=>pick(i);
b.onpointermove=e=>{if(on!=i)pick(i);const r=b.getBoundingClientRect();b.style.setProperty('--mx',e.clientX-r.left+'px');b.style.setProperty('--my',e.clientY-r.top+'px')};box.append(b)});
box.onpointerenter=box.onfocusin=()=>{hold=true;sync()};box.onpointerleave=box.onfocusout=()=>{hold=false;sync()};
box.addEventListener('animationend',e=>{if(e.animationName=='fill')pick((on+1)%7)});
new IntersectionObserver(([e])=>{vis=e.isIntersecting;sync()},{threshold:.4}).observe(box);
const P=[['Race 7-Zip','race'],['Crush a file','press'],['Formats','formats'],['Safety','safe'],['Seven crates','inside'],['Commands','cli'],['Download','get']],pal=$('#pal'),q=$('#q');
const list=()=>$('#res').innerHTML=P.filter(a=>a[0].toLowerCase().includes(q.value.toLowerCase())).map(a=>`<a href="#${a[1]}">${a[0]}</a>`).join('');
const pop=()=>{if(pal.open)return pal.close();q.value='';list();pal.showModal()};
$('#kb').onclick=pop;q.oninput=list;q.onkeydown=e=>{if(e.key=='Enter'){e.preventDefault();$('#res a')?.click()}};$('#res').onclick=()=>pal.close();
addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()=='k'){e.preventDefault();pop()}});
const goal=()=>Math.min(1,Math.max(0,scrollY/(hero.offsetHeight-H)/.85));
function tick(){const g=goal(),d=g-p;if(Math.abs(d)>.0004){p=still?g:p+d*.11;draw()}requestAnimationFrame(tick)}
p=goal();draw();tick();
[['../../.ssh/authorized_keys','Climbs out of your folder','the Zip-Slip guard'],['safe[U+202E]gpj.exe','Really an .exe disguised with a right-to-left override','BiDi sanitizing'],['notes.txt:payload.exe','Hides a second stream on Windows','ADS sanitizing'],['CON.txt','A name Windows reserves','reserved-name sanitizing'],['tiny.zip that unpacks to petabytes','Fills your disk','BombGuard']].forEach(([a,w,g])=>{const e=document.createElement('button');e.className='cmd trap';e.innerHTML=`<code>${a.replace('[U+202E]','<span class="bidi" title="Unicode U+202E right-to-left override">RLO</span>')}</code><span>${w}</span>`;e.onpointerenter=e.onfocus=e.onclick=()=>{e.classList.add('caught');e.lastChild.textContent='Handled by '+g};$('#bad').append(e)});
