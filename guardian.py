#!/usr/bin/python3
"""Local observer and evidence-bound naming for approved user-owned launch services."""
import argparse, shutil, collections, datetime, fcntl, hashlib, html, json, os, pathlib, plistlib, re, shlex, sqlite3, subprocess, tempfile, time
P=pathlib.Path
HOME=P.home()
BASE=HOME/'Library/Application Support/Mars Item Guardian'
LABEL='com.mars.item-naming-guardian'

def digest(b): return hashlib.sha256(b).hexdigest()
def stamp(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def atomic(p,b):
    p=P(p); p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=str(p.parent),prefix='.guardian-')
    try:
        with os.fdopen(fd,'wb') as f: f.write(b); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def save(p,d): atomic(p,json.dumps(d,ensure_ascii=False,indent=2).encode())
def read(p,default=None):
    try: return json.loads(P(p).read_text())
    except FileNotFoundError: return default

def command(args):
    r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    if r.returncode: raise RuntimeError('command failed: '+P(args[0]).name)
    return r.stdout

def missing_status(path):
    p=P(path)
    if len(p.parts)>2 and p.parts[1]=='Volumes' and not os.path.ismount('/Volumes/'+p.parts[2]): return '外置卷未挂载：保留'
    return '当前不可见：保留，不能据此判定已卸载'

def delta(old,new):
    return ([k for k in new if k not in old], [k for k in new if k in old and new[k]!=old[k]], [k for k in old if k not in new])

def coverage_counts(coverage):
    errors=sum(c.get('status') in ('不可读取或扫描未完成','未解析','不可用') for c in coverage)
    unverified=sum(c.get('status','').startswith('路径不存在') for c in coverage)
    limits=sum(c.get('status','').startswith('覆盖限制') for c in coverage)
    return {'coverage_gaps':errors+unverified,'coverage_errors':errors,'coverage_unverified':unverified,'coverage_limits':limits}

class Scan:
    def __init__(self): self.rows={}; self.coverage=[]
    def source(self,name,fn):
        before=len(self.rows)
        try:
            fn(); self.coverage.append({'source':name,'status':'ok','records_added':len(self.rows)-before})
        except Exception as e:
            self.coverage.append({'source':name,'status':'不可读取或扫描未完成','error_type':type(e).__name__})
    def source_if_present(self,name,path,fn):
        if not path.exists():
            self.coverage.append({'source':name,'status':'路径不存在；未通过该路径验证授权状态','records_added':0})
            return
        self.source(name,fn)
    def add(self,kind,key,name,path='',**extra):
        self.rows[kind+':'+key]={'kind':kind,'name':name,'path':str(path),**extra}
    def launches(self,root):
        if not root.exists(): return
        for p in sorted(root.glob('*.plist')):
            try:
                b=p.read_bytes(); d=plistlib.loads(b); target=d.get('Program') or (d.get('ProgramArguments') or [''])[0]
                self.add('启动服务',str(p),d.get('Label',p.stem),p,executable=target,identity=digest(b),target_present=P(target).exists() if target else False)
            except Exception as e: self.coverage.append({'source':str(p),'status':'未解析','error_type':type(e).__name__})
    def apps(self):
        apps=set()
        for root in [P('/Applications'),HOME/'Applications',P('/System/Applications')]:
            if not root.exists(): continue
            for parent,dirs,files in os.walk(root):
                for n in list(dirs):
                    if n.endswith('.app'): apps.add(str(P(parent)/n)); dirs.remove(n)
                if len(P(parent).relative_to(root).parts)>3: dirs[:]=[]
        try:
            apps.update(x for x in command(['/usr/bin/mdfind','kMDItemContentType == "com.apple.application-bundle"']).decode().splitlines() if x.endswith('.app'))
        except Exception as e: self.coverage.append({'source':'Spotlight其他路径应用发现','status':'不可用','error_type':type(e).__name__})
        for a in sorted(apps):
            app=P(a)
            if not app.exists(): continue
            self.bundle(app)
            for sub in ['Contents/Library/LoginItems','Contents/Library/LaunchAgents','Contents/Library/LaunchDaemons','Contents/PlugIns','Contents/Library/SystemExtensions','Contents/XPCServices']:
                root=app/sub
                if not root.is_dir(): continue
                if sub.endswith(('LaunchAgents','LaunchDaemons')): self.source(str(root),lambda r=root:self.launches(r))
                else:
                    for child in root.iterdir():
                        if child.is_dir(): self.bundle(child,owner=a)
    def bundle(self,p,owner=''):
        info=p/'Contents/Info.plist'
        if not info.is_file(): return
        try:
            b=info.read_bytes(); d=plistlib.loads(b)
            self.add('软件组件' if owner else '应用',str(p),d.get('CFBundleDisplayName') or d.get('CFBundleName') or p.stem,p,bundle_id=d.get('CFBundleIdentifier',''),version=d.get('CFBundleShortVersionString',''),owner=owner,identity=digest(b))
            for i,s in enumerate(d.get('NSServices',[])):
                self.add('快捷服务',str(p)+':'+str(i),str(s.get('NSMenuItem',{}).get('default','服务')),p,owner=str(p),identity=digest(plistlib.dumps(s)))
        except Exception as e: self.coverage.append({'source':str(info),'status':'未解析','error_type':type(e).__name__})
    def btm(self):
        root=P('/private/var/db/com.apple.backgroundtaskmanagement')
        files=list(root.glob('BackgroundItems-v18*.btm'))
        if not files: raise RuntimeError('BTM format unavailable')
        for p in files:
            def one():
                objects=plistlib.loads(p.read_bytes())['$objects']
                def scalar(v):
                    if isinstance(v,plistlib.UID): v=objects[v.data]
                    if isinstance(v,(str,int,float,bool)): return None if v=='$null' else v
                    if isinstance(v,dict) and 'NS.relative' in v: return scalar(v['NS.relative'])
                    return None
                for i,d in enumerate(objects):
                    if isinstance(d,dict) and 'identifier' in d and 'name' in d:
                        row={k:scalar(d.get(k)) for k in ['identifier','name','url','executablePath','disposition','type','bundleIdentifier']}
                        key=p.name+':'+str(row['identifier'])+':'+str(row['url'])
                        self.add('后台注册',key,row.pop('name') or '',row.pop('url') or '',**row)
            self.source('后台数据库 '+p.name,one)
    def tcc(self,p):
        conn=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=1)
        try:
            for service,client,ctype,value in conn.execute('SELECT service,client,client_type,auth_value FROM access'):
                self.add('隐私权限',str(p)+':'+service+':'+client,client,client if ctype==1 else '',service=service,authorization=value)
        finally: conn.close()
    def firewall(self):
        raw=command(['/usr/libexec/ApplicationFirewall/socketfilterfw','--listapps']).decode()
        path=None
        for line in raw.splitlines():
            m=re.match(r'\d+\s*:\s*(.*)',line.strip())
            if m: path=m.group(1)
            elif path and ('connections' in line.lower()): self.add('防火墙',path,P(path).name,path,state=line.strip()); path=None
    def extensions(self):
        for line in command(['/usr/bin/systemextensionsctl','list']).decode().splitlines():
            if not line.strip(): continue
            self.add('系统扩展',digest(line.encode()),line.strip())
        raw=command(['/usr/bin/pluginkit','-m','-A','-D']).decode()
        for line in raw.splitlines():
            if line.strip(): self.add('应用扩展',digest(line.encode()),line.strip())
    def fingerprints(self):
        paths=[HOME/'Library/Preferences/com.apple.ncprefs.plist',HOME/'Library/Preferences/com.apple.symbolichotkeys.plist',P('/Library/Preferences/com.apple.networkextension.plist'),HOME/'Library/Group Containers/group.com.apple.controlcenter/Library/Preferences/group.com.apple.controlcenter.plist']
        for p in paths:
            def one(p=p):
                self.add('设置存储变更',str(p),p.stem,p,identity=digest(p.read_bytes()))
            self.source(str(p),one)
    def run(self):
        for root in [HOME/'Library/LaunchAgents',P('/Library/LaunchAgents'),P('/Library/LaunchDaemons')]: self.source(str(root),lambda r=root:self.launches(r))
        self.source('应用、内嵌服务与快捷服务',self.apps)
        self.source('后台注册',self.btm)
        for p in [P('/Library/Application Support/com.apple.TCC/TCC.db'),HOME/'Library/Application Support/com.apple.TCC/TCC.db']:
            self.source_if_present('隐私权限 '+str(p),p,lambda p=p:self.tcc(p))
        self.source('防火墙',self.firewall); self.source('系统与应用扩展',self.extensions)
        for root in [P('/Library/Audio/Plug-Ins/HAL'),HOME/'Library/Audio/Plug-Ins/HAL',P('/Library/PreferencePanes'),HOME/'Library/PreferencePanes',HOME/'Library/Services',P('/Library/Services')]:
            def scanroot(root=root):
                if root.is_dir():
                    for p in root.iterdir():
                        if p.is_dir(): self.bundle(p,owner=str(root))
            self.source(str(root),scanroot)
        self.fingerprints()
        self.coverage.append({'source':'用户受保护隐私库、部分通知与网络设置的逐项用途','status':'覆盖限制：不绕过系统保护；存储指纹只能发现变化，不能解释每个项目'})
        self.coverage.append({'source':'未被Spotlight索引的任意目录、离线外置卷、其他用户私有项目','status':'覆盖限制：不能保证发现；已登记路径持续追踪，不递归扫描个人文件'})
        return self

def reconcile(scan,old,rules):
    current=scan.rows; added,changed,missing=delta(old,current)
    events=[]
    for typ,keys in [('新增',added),('变化',changed),('当前不可见',missing)]:
        for k in keys:
            # Read permission changes are coverage events, not disappeared software.
            if typ=='当前不可见':
                category=old[k].get('kind','')
                failed=[c for c in scan.coverage if c['status']!='ok']
                if category in ['隐私权限','后台注册','设置存储变更'] and failed: continue
            r=current.get(k,old.get(k)); event={'kind':typ,'key':k,'name':r['name'],'path':r.get('path','')}
            rule=rules.get(k)
            if rule and r==rule['baseline']: event['resolution']='已核实：'+rule['purpose']
            elif typ=='当前不可见': event['resolution']=missing_status(r['path']) if r.get('path','').startswith('/') else '当前不可见：保留，可能是权限或扫描变化'
            else: event['resolution']='仅记录；用途或身份变化需核实'
            events.append(event)
    return events

def report(base,state,rules):
    esc=lambda x:html.escape(str(x))
    rows=[]
    automatic=read(base/'automatic-naming.json',{}).get('results',[])
    names={x['label']:x['name'] for x in automatic if x['status'] in ['applied','already_normalized']}
    for k,r in state['items'].items():
        rule=rules.get(k)
        ident=r.get('identifier','') or ''
        label=r['name'] if r['kind']=='启动服务' else ident.split('.',1)[1] if ident.startswith(('8.','16.')) else ''
        purpose=names.get(label) or (rule['purpose'] if rule and r==rule['baseline'] else ('归属：'+r['owner'] if r.get('owner') else '尚无已核实用途；保留原项'))
        rows.append('<tr>'+''.join('<td>'+esc(x)+'</td>' for x in [r['kind'],r['name'],purpose,r.get('path','')])+'</tr>')
    body='''<!doctype html><meta charset="utf-8"><title>本机项目命名管家</title><style>body{font:15px system-ui;margin:32px;background:#f5f6f8;color:#182332}td,th{padding:10px;text-align:left;border-bottom:1px solid #ddd;word-break:break-all}table{width:100%;border-collapse:collapse}input{padding:12px;width:80%}pre{white-space:pre-wrap}</style><h1>本机项目命名管家</h1><p>本地自动核查 · 不上传数据 · 不自动删除 · 不改第三方签名或权限</p>'''
    body+='<p>最近核查（UTC）：'+esc(state['at'])+'；项目 '+str(len(state['items']))+'</p>'
    body+='<details open><summary>当前需处理项目（历史变更不计入）</summary><pre>'+esc(json.dumps(list(read(base/'待核查.json',{}).values())[-30:],ensure_ascii=False,indent=2))+'</pre></details>'
    body+='<details open><summary>受保护项目复核（不计入命名待办）</summary><pre>'+esc(json.dumps(list(read(base/'规则复核.json',{}).values()),ensure_ascii=False,indent=2))+'</pre></details>'
    body+='<details open><summary>自动规范化与系统显示验证</summary><pre>'+esc(json.dumps(read(base/'automatic-naming.json',{}),ensure_ascii=False,indent=2))+'</pre></details>'
    body+='<details><summary>覆盖限制与读取状态</summary><pre>'+esc(json.dumps(read(base/'coverage.json',[]),ensure_ascii=False,indent=2))+'</pre></details>'
    body+='<p><a href="变更历史.json">累计变更历史</a> · <a href="coverage.json">覆盖范围与读取限制</a></p><input id="q" placeholder="搜索名称、用途、来源路径"><table><thead><tr><th>类别</th><th>名称</th><th>用途／归属</th><th>路径</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table>'
    body+='''<script>document.getElementById('q').oninput=function(){for(const r of document.querySelectorAll('tbody tr'))r.hidden=!r.textContent.toLowerCase().includes(this.value.toLowerCase())}</script>'''
    atomic(base/'项目用途看板.html',body.encode())

def permission_baselines(events,coverage):
    prefixes=[]
    for c in coverage:
        if c.get('status')=='ok': continue
        source=c.get('source','')
        if source=='后台注册': prefixes.append('后台注册:')
        elif source.startswith('隐私权限 '): prefixes.append('隐私权限:'+source[len('隐私权限 '):]+':')
        elif source.endswith('com.apple.controlcenter.plist'): prefixes.append('设置存储变更:'+source)
    return [e for e in events if e['kind']=='新增' and any(e['key'].startswith(p) for p in prefixes)]

def run_automatic_naming(base):
    import normalizer
    normalizer.process_requests(base)
    previous=read(base/'automatic-naming.json',{}).get('results',[])
    return normalizer.normalize(base,refresh_labels=[x['label'] for x in previous if not x.get('display_verified')])

def current_background_records(scan, launch):
    from urllib.parse import unquote, urlparse
    label=launch['name']
    return [r for r in scan.rows.values() if r['kind']=='后台注册'
        and r.get('identifier') in ('8.'+label,'16.'+label)
        and unquote(urlparse(r.get('path','')).path)==launch['path']]

def current_actions(scan, results):
    from normalizer import validate_name, Protected
    actions={}
    launches={r['name']:r for r in scan.rows.values() if r['kind']=='启动服务'}
    statuses={r['label']:r for r in results}
    for result in results:
        if result['status']=='protected': actions[result['label']]={**result,'resolution':'来源或配置变化，保留原项；不自动重新授权'}
    for r in scan.rows.values():
        if r['kind']!='后台注册': continue
        ident=r.get('identifier') or ''
        if not ident.startswith(('8.','16.')): continue
        label=ident.split('.',1)[1];launch=launches.get(label)
        if not launch: continue
        if r not in current_background_records(scan,launch):continue
        local=str(P.home()/'Library/LaunchAgents') in launch['path'] or label.startswith(('com.mars.','local.mars.'))
        vague=re.fullmatch(r'(?:bash|sh|zsh|csh|python[\d.]*|Python|node|ruby|perl|osascript|exec|cc-switch|[^/]+\.sh)',r['name'])
        if not local or not vague: continue
        status=statuses.get(label,{})
        actions.setdefault(label,{'label':label,'name':r['name'],'path':launch['path'],'status':'awaiting_display' if status.get('status') in ['applied','already_normalized'] else 'needs_evidence','resolution':'启动配置已规范，等待系统显示刷新' if status else '用途未登记或系统服务：保留原项'})
    # User-authored services must explain their purpose even if their current
    # name is a normal English product-like string. Do not impose this policy
    # on vendor-owned applications in the same LaunchAgents directory.
    for label,launch in launches.items():
        if not label.startswith(('com.mars.','local.mars.')) or label in actions:
            continue
        # BTM also retains obsolete registrations. Only the exact current plist
        # can be used as evidence of the current display name.
        records=current_background_records(scan,launch)
        names=sorted(set(r['name'] for r in records))
        if not names:
            names=[P(launch.get('executable','')).name]
        try:
            for name in names:validate_name(name)
        except (Protected,TypeError):
            status=statuses.get(label,{})
            normalized=status.get('status') in ('applied','already_normalized')
            actions[label]={'label':label,'name':' / '.join(names),'path':launch['path'],
                'status':'awaiting_display' if normalized else 'needs_evidence',
                'resolution':'启动配置已规范，等待系统显示刷新' if normalized else '自建服务名称未完整说明类别、项目与用途；需核实后规范'}
    return list(actions.values())

def badge_counts(actions):
    naming,review=partition_actions(actions)
    return {
        'naming':len(naming),
        'review':len(review),
    }

def partition_actions(actions):
    review=[action for action in actions if action['status']=='protected']
    naming=[action for action in actions if action['status']!='protected']
    return naming,review

def observed_results(scan, results):
    launches={r['name']:r for r in scan.rows.values() if r['kind']=='启动服务'}
    for r in results:
        launch=launches.get(r['label'])
        matches=current_background_records(scan,launch) if launch else []
        r['display_verified']=bool(matches) and all(x['name']==r['name'] for x in matches)
    return results

def scan_once(base):
    base.mkdir(parents=True,exist_ok=True)
    with open(base/'scan.lock','a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: return
        old=read(base/'state.json',{}); rules=read(base/'rules.json',{})
        automatic=run_automatic_naming(base)
        scan=Scan().run(); automatic=observed_results(scan,automatic); state={'at':stamp(),'items':scan.rows}
        events=reconcile(scan,old.get('items',{}),rules) if old else []
        # Newly readable protected records after permission changes establish a baseline.
        previous_coverage=read(base/'coverage.json',[])
        gaps=[c.get('source','') for c in previous_coverage if c.get('status')!='ok']
        baseline_events=permission_baselines(events,previous_coverage)
        if baseline_events:
            save(base/'permission-baseline.json',{'at':stamp(),'reason':'Previously unreadable source; not evidence of installation','events':baseline_events})
            events=[e for e in events if e not in baseline_events]
        inbox=read(base/'变更历史.json',None)
        if inbox is None: inbox=read(base/'待核查.json',{})
        for e in events:
            key=digest(json.dumps(e,sort_keys=True,ensure_ascii=False).encode())
            if key not in inbox: inbox[key]={'first_seen':stamp(),**e}
        save(base/'变更历史.json',inbox)
        actions=current_actions(scan,automatic)
        naming_actions,review_alerts=partition_actions(actions)
        counts=badge_counts(actions)
        save(base/'待核查.json',{x['label']:x for x in naming_actions})
        save(base/'规则复核.json',{x['label']:x for x in review_alerts})
        save(base/'automatic-naming.json',{'at':stamp(),'results':automatic})
        save(base/'coverage.json',scan.coverage)
        save(base/'state.json',state); report(base,state,rules)
        # Background completion evidence contains no project paths or command arguments.
        save(base/'health.json',{'last_success':state['at'],'items':len(scan.rows),**coverage_counts(scan.coverage),'current_actions':len(actions),'naming_actions':counts['naming'],'review_alerts':counts['review'],'auto_managed':len(automatic),'auto_applied':sum(x['status']=='applied' for x in automatic)})
        print(json.dumps({'items':len(scan.rows),'new_events':len(events),'pending':len(actions),'at':state['at']}))

def validate_registration(d):
    for k in ['name','purpose','project','executable']:
        if not isinstance(d.get(k),str) or not d[k].strip(): raise ValueError('missing '+k)
    if not re.fullmatch(r'[^/\x00-\x1f-]{2,20}-[^/\x00-\x1f-]{2,40}-[^/\x00-\x1f-]{6,100}',d['name']): raise ValueError('name must be 类别-项目-具体用途')
    if len(d['purpose'])<12 or d['name'].split('-')[-1] in ['提供后台运行服务','执行后台服务程序']: raise ValueError('purpose too vague')
    if not P(d['project']).is_absolute() or not P(d['project']).is_dir(): raise ValueError('project missing')
    if not P(d['executable']).is_absolute() or not P(d['executable']).is_file() or not os.access(d['executable'],os.X_OK): raise ValueError('executable missing')
    if any('\n' in d[k] or '\r' in d[k] for k in ['project','executable']): raise ValueError('newline in path')
    if P(d['executable']).name.lower() in ['codex','claude']: raise ValueError('background AI CLI forbidden')
    if d.get('arguments'): raise ValueError('arguments not accepted: use a project-owned launcher, keep credentials in Keychain')

def register(base,manifest,apply):
    d=read(manifest); validate_registration(d)
    token=digest((d['project']+'\0'+d['name']).encode())[:16]; label='com.mars.named.'+token
    directory=base/'registered'/token; app=directory/(d['name']+'.app'); executable=app/'Contents/MacOS'/d['name']
    plist=HOME/'Library/LaunchAgents'/(label+'.plist')
    result={'label':label,'name':d['name'],'plist':str(plist),'action':'创建规范启动项；不会立即启动；下次登录生效','uninstall':'launchctl bootout gui/'+str(os.getuid())+'/'+label+' 后仅移除此 plist 和 registered/'+token}
    if apply:
        if plist.exists() or directory.exists(): raise ValueError('existing registration: refusing overwrite')
        directory.mkdir(parents=True,mode=0o700)
        executable.parent.mkdir(parents=True)
        shutil.copy2(base/'launcher',executable); executable.chmod(0o700)
        atomic(app/'Contents/Resources/original-executable',(d['executable']+'\n').encode())
        atomic(app/'Contents/Info.plist',plistlib.dumps({'CFBundleIdentifier':label,'CFBundleName':d['name'],'CFBundleDisplayName':d['name'],'CFBundleExecutable':d['name'],'CFBundlePackageType':'APPL','LSUIElement':True}))
        command(['/usr/bin/codesign','--force','--sign','-',str(app)])
        config={'Label':label,'AssociatedBundleIdentifiers':[label],'Program':str(executable),'ProgramArguments':[str(executable)],'RunAtLoad':True,'WorkingDirectory':d['project'],'ProcessType':'Background'}
        # Exclusive create: never replace an existing service.
        with open(plist,'xb') as f: os.chmod(plist,0o600); f.write(plistlib.dumps(config))
        save(directory/'registration.json',{**d,**result,'created_at':stamp()})
        # Bind explanatory rule to this exact configuration, never to a generic label alone.
        rules=read(base/'rules.json',{})
        row={'kind':'启动服务','name':label,'path':str(plist),'executable':str(executable),'identity':digest(plist.read_bytes()),'target_present':True}
        rules['启动服务:'+str(plist)]={'baseline':row,'purpose':d['name'],'evidence':'用户通过规范入口登记'}
        save(base/'rules.json',rules)
        import normalizer
        normalizer.enroll_rule(base,plist.resolve(),d['name'],[P(d['executable'])],home=HOME.resolve(),original_target=d['executable'])
    print(json.dumps(result,ensure_ascii=False,indent=2))

def main():
    a=argparse.ArgumentParser(); a.add_argument('--base',type=P,default=BASE)
    sub=a.add_subparsers(dest='action',required=True); sub.add_parser('scan')
    approve=sub.add_parser('approve');approve.add_argument('plist',type=P);approve.add_argument('name');approve.add_argument('--source',type=P,action='append',required=True)
    restore=sub.add_parser('restore');restore.add_argument('label')
    rotate=sub.add_parser('rotate');rotate.add_argument('label');rotate.add_argument('--target',type=P,required=True)
    rotate.add_argument('--source',type=P,action='append',required=True)
    rotate.add_argument('--working-directory',type=P,required=True);rotate.add_argument('--apply',action='store_true')
    r=sub.add_parser('register'); r.add_argument('manifest'); r.add_argument('--apply',action='store_true')
    args=a.parse_args()
    if args.action=='scan': scan_once(args.base)
    elif args.action=='register': register(args.base,args.manifest,args.apply)
    else:
        import normalizer
        if args.action=='approve': result=normalizer.enroll_rule(args.base,args.plist,args.name,args.source)
        elif args.action=='rotate': result=normalizer.rotate_rule(args.base,args.label,args.target,args.source,args.working_directory,home=HOME,apply=args.apply)
        else: result=normalizer.restore(args.base,args.label)
        print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__': main()
