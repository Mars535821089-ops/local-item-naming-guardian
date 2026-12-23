import unittest,tempfile,pathlib,unittest.mock as mock
import guardian as g
class Safety(unittest.TestCase):
 def test_coverage_summary_separates_errors_unverified_paths_and_limits(self):
  coverage=[{'status':'ok'},{'status':'未解析'},{'status':'路径不存在；未通过该路径验证授权状态'},{'status':'覆盖限制：不绕过系统保护'}]
  self.assertEqual(g.coverage_counts(coverage),{'coverage_gaps':2,'coverage_errors':1,'coverage_unverified':1,'coverage_limits':1})
 def test_missing_privacy_database_is_not_reported_as_permission_denial(self):
  scan=g.Scan()
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/'TCC.db'
   scan.source_if_present('privacy',path,lambda: (_ for _ in ()).throw(AssertionError('must not open missing database')))
  self.assertEqual(scan.coverage,[{'source':'privacy','status':'路径不存在；未通过该路径验证授权状态','records_added':0}])
 def test_offline_volume_never_obsolete(self):
  with mock.patch('os.path.ismount',return_value=False): self.assertIn('保留',g.missing_status('/Volumes/offline/project/run'))
 def test_permission_gap_suppresses_false_removal(self):
  scan=g.Scan();scan.coverage=[{'source':'privacy','status':'不可读取'}]
  self.assertEqual(g.reconcile(scan,{'x':{'kind':'隐私权限','name':'x','path':'/x'}},{}),[])
 def test_permission_baseline_is_per_database(self):
  events=[{'kind':'新增','key':'隐私权限:/system/db:service:app'},{'kind':'新增','key':'隐私权限:/user/db:service:app'}]
  self.assertEqual(g.permission_baselines(events,[{'source':'隐私权限 /user/db','status':'不可读取'}]),[events[1]])
 def test_identity_change_does_not_inherit_purpose(self):
  a={'name':'node','path':'/x','identity':'old'};b={**a,'identity':'new'};s=g.Scan();s.rows={'x':b}
  events=g.reconcile(s,{'x':a},{'x':{'baseline':a,'purpose':'known'}})
  self.assertNotIn('已核实',events[0]['resolution'])
 def test_no_change_no_events(self):
  s=g.Scan();s.rows={'x':{'name':'ok','path':'/x'}};self.assertEqual(g.reconcile(s,s.rows,{}),[])
 def test_failure_never_deletes(self):
  e=g.reconcile(g.Scan(),{'x':{'name':'x','path':'/x'}},{})[0];self.assertIn('保留',e['resolution'])
 def test_invalid_name_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   for name in ['node','系统-项目-后台服务','系统/坏-项目-这是明确的用途说明']:
    with self.assertRaises(ValueError): g.validate_registration({'name':name,'purpose':'明确具体用途至少十二个字符的描述','project':d,'executable':'/bin/echo'})
 def test_report_escapes_untrusted_metadata(self):
  with tempfile.TemporaryDirectory() as d:
   g.report(pathlib.Path(d),{'at':'now','items':{'x':{'name':'<script>alert(1)</script>','kind':'app','path':'/x'}}},{})
   out=(pathlib.Path(d)/'项目用途看板.html').read_text();self.assertIn('&lt;script&gt;',out)
 def test_registration_exclusive_and_wrapper_works(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);(p/'Library/LaunchAgents').mkdir(parents=True);base=p/'base';base.mkdir()
   import shutil,subprocess,json
   shutil.copy2(pathlib.Path(__import__('os').environ.get('GUARDIAN_LAUNCHER',str(pathlib.Path(__file__).parent/'launcher'))),base/'launcher')
   manifest=p/'input.json';g.save(manifest,{'name':'系统维护-测试项目-输出安全测试完成标记','purpose':'仅用于验证规范入口的独立测试程序','project':str(p),'executable':'/usr/bin/true'})
   with mock.patch.object(g,'HOME',p):
    g.register(base,str(manifest),True)
    with self.assertRaises(ValueError):g.register(base,str(manifest),True)
   apps=list((base/'registered').glob('*/*.app'));exe=next((apps[0]/'Contents/MacOS').iterdir());self.assertEqual(subprocess.run([str(exe)]).returncode,0)
   (apps[0]/'Contents/Resources/original-executable').write_text(str(exe)+'\n');self.assertEqual(subprocess.run([str(exe)]).returncode,126)
 def test_argument_secrets_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(ValueError):g.validate_registration({'name':'系统维护-测试项目-输出安全测试完成标记','purpose':'仅用于验证规范入口的独立测试程序','project':d,'executable':'/bin/echo','arguments':['--token','fake']})
if __name__=='__main__':unittest.main()

class AutomaticScan(unittest.TestCase):
 def test_scan_executes_normalizer_before_collection(self):
  import os
  with tempfile.TemporaryDirectory() as d:
   calls=[];scan=g.Scan()
   with mock.patch.object(g,'run_automatic_naming',side_effect=lambda base:calls.append('normalize') or []),mock.patch.object(g.Scan,'run',side_effect=lambda:calls.append('collect') or scan):
    g.scan_once(pathlib.Path(d))
   self.assertEqual(calls,['normalize','collect'])
 def test_resolved_historical_item_is_not_a_current_action(self):
  scan=g.Scan();scan.rows={'启动服务:/x':{'kind':'启动服务','name':'local.x','path':'/x','executable':'/state/用途名称'}}
  self.assertEqual(g.current_actions(scan,[{'label':'local.x','name':'系统-项目-明确描述服务用途','status':'already_normalized'}]),[])
 def test_unknown_generic_service_is_current_action(self):
  launch=pathlib.Path.home()/'Library/LaunchAgents/local.x.plist'
  scan=g.Scan();scan.rows={'launch':{'kind':'启动服务','name':'local.x','path':str(launch),'executable':'/usr/bin/python3'},'btm':{'kind':'后台注册','name':'python3','identifier':'8.local.x','path':launch.as_uri()}}
  self.assertEqual(g.current_actions(scan,[])[0]['label'],'local.x')

class CompletePurposeAudit(unittest.TestCase):
 def scan(self,label,name,registered=True):
  scan=g.Scan()
  scan.rows['launch']={'kind':'启动服务','name':label,'path':str(pathlib.Path.home()/'Library/LaunchAgents'/(label+'.plist')),'executable':'/Applications/'+name+'.app/Contents/MacOS/'+name}
  if registered:scan.rows['btm']={'kind':'后台注册','name':name,'identifier':'8.'+label,'path':pathlib.Path(scan.rows['launch']['path']).as_uri()}
  return scan
 def test_custom_english_name_is_not_mistaken_for_a_complete_purpose(self):
  actions=g.current_actions(self.scan('com.mars.example-dns','Example Network DNS'),[])
  self.assertEqual([x['label'] for x in actions],['com.mars.example-dns'])
 def test_custom_unregistered_launch_is_also_checked(self):
  actions=g.current_actions(self.scan('local.mars.example','Example Inventory',False),[])
  self.assertEqual(actions[0]['status'],'needs_evidence')
 def test_recognizable_third_party_product_is_preserved(self):
  self.assertEqual(g.current_actions(self.scan('com.google.GoogleUpdater.wake','GoogleUpdater'),[]),[])
 def test_clear_custom_purpose_does_not_create_a_false_positive(self):
  self.assertEqual(g.current_actions(self.scan('com.mars.example','网络盘点-示例项目-发布节点清单与变更通知'),[]),[])
 def test_actual_display_regression_is_not_hidden_by_a_successful_rule(self):
  result={'label':'com.mars.example','name':'网络盘点-示例项目-发布节点清单与变更通知','status':'already_normalized'}
  self.assertEqual(g.current_actions(self.scan('com.mars.example','Example Inventory'),[result])[0]['status'],'awaiting_display')
 def test_stale_generic_record_cannot_override_current_purpose(self):
  label='com.mars.example';name='网络盘点-示例项目-发布节点清单与变更通知'
  scan=self.scan(label,name)
  scan.rows['old']={'kind':'后台注册','name':'python3','identifier':'8.'+label,'path':'file:///obsolete/example.plist'}
  self.assertEqual(g.current_actions(scan,[]),[])
  results=g.observed_results(scan,[{'label':label,'name':name,'status':'already_normalized'}])
  self.assertTrue(results[0]['display_verified'])
 def test_stale_clear_name_cannot_hide_current_generic_name(self):
  label='com.mars.example';name='网络盘点-示例项目-发布节点清单与变更通知'
  scan=self.scan(label,'python3')
  scan.rows['old']={'kind':'后台注册','name':name,'identifier':'8.'+label,'path':'file:///obsolete/example.plist'}
  self.assertEqual(g.current_actions(scan,[])[0]['name'],'python3')
  self.assertFalse(g.observed_results(scan,[{'label':label,'name':name,'status':'already_normalized'}])[0]['display_verified'])

class BadgeCounts(unittest.TestCase):
 def test_empty_counts(self):
  self.assertEqual(g.badge_counts([]),{'naming':0,'review':0})
 def test_protected_items_do_not_count_as_naming_work(self):
  actions=[{'status':'protected'} for _ in range(23)]
  self.assertEqual(g.badge_counts(actions),{'naming':0,'review':23})
 def test_naming_and_protected_counts_are_separate(self):
  actions=[{'status':'awaiting_display'}]+[{'status':'protected'} for _ in range(6)]
  self.assertEqual(g.badge_counts(actions),{'naming':1,'review':6})
 def test_scan_persists_protected_reviews_separately_and_keeps_history(self):
  with tempfile.TemporaryDirectory() as d:
   base=pathlib.Path(d);history={'old-event':{'kind':'历史事件','name':'保留原样'}}
   g.save(base/'变更历史.json',history);scan=g.Scan()
   actions=[{'label':'local.mars.naming','name':'python3','status':'needs_evidence'},
            {'label':'local.mars.protected','name':'python3','status':'protected','resolution':'保留并复核'}]
   with mock.patch.object(g,'run_automatic_naming',return_value=[]), \
        mock.patch.object(g.Scan,'run',return_value=scan), \
        mock.patch.object(g,'current_actions',return_value=actions):
    g.scan_once(base)
   self.assertEqual(list(g.read(base/'待核查.json',{})),['local.mars.naming'])
   self.assertEqual(list(g.read(base/'规则复核.json',{})),['local.mars.protected'])
   self.assertEqual(g.read(base/'变更历史.json',{}),history)
   health=g.read(base/'health.json',{})
   self.assertEqual((health['naming_actions'],health['review_alerts']),(1,1))
   dashboard=(base/'项目用途看板.html').read_text()
   self.assertIn('当前需处理项目',dashboard)
   self.assertIn('受保护项目复核',dashboard)
