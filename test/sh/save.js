// How Mac apps save files: osascript -l JavaScript save.js. Each way: the new text is there, the old and temporary files are not
ObjC.import('Foundation');
var fm=$.NSFileManager.defaultManager, d='/tmp/savetest', out=[];
fm.removeItemAtPathError(d,null); fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(d,true,$(),null);
function put(p,t){$(t).writeToFileAtomicallyEncodingError(p,false,4,null)}
function get(p){var s=$.NSString.stringWithContentsOfFileEncodingError(p,4,null);return s.isNil()?null:s.js}
function ls(p){return ObjC.deepUnwrap(fm.contentsOfDirectoryAtPathError(p,null))}
function t(n,ok,x){out.push((ok?'ok  ':'BAD ')+n+(ok?'':'  '+x))}
var e=$(),r;
put(d+'/a.txt','old'); put(d+'/b.txt','new');
r=fm.replaceItemAtURLWithItemAtURLBackupItemNameOptionsResultingItemURLError($.NSURL.fileURLWithPath(d+'/a.txt'),$.NSURL.fileURLWithPath(d+'/b.txt'),$(),0,null,e);
t('replaceItemAtURL',r&&get(d+'/a.txt')=='new'&&ls(d).length==1,r+' '+get(d+'/a.txt')+' '+ls(d)+' '+(e.isNil()?'':e.localizedDescription.js));
put(d+'/b.txt','third'); e=$();
r=fm.replaceItemAtURLWithItemAtURLBackupItemNameOptionsResultingItemURLError($.NSURL.fileURLWithPath(d+'/a.txt'),$.NSURL.fileURLWithPath(d+'/b.txt'),$('bak.txt'),2,null,e);
t('replaceItemAtURL, backup kept',r&&get(d+'/a.txt')=='third'&&get(d+'/bak.txt')=='new',r+' '+ls(d)+' '+(e.isNil()?'':e.localizedDescription.js));
r=$('fourth').writeToFileAtomicallyEncodingError(d+'/a.txt',true,4,null); t('writeToFile atomically',r&&get(d+'/a.txt')=='fourth',ls(d));
r=$('x').dataUsingEncoding(4).writeToURLOptionsError($.NSURL.fileURLWithPath(d+'/a.txt'),1,null); t('NSData atomic',r&&get(d+'/a.txt')=='x',ls(d));
fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(d+'/A',true,$(),null); put(d+'/A/1','1'); fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(d+'/B',true,$(),null); put(d+'/B/2','2'); e=$();
r=fm.replaceItemAtURLWithItemAtURLBackupItemNameOptionsResultingItemURLError($.NSURL.fileURLWithPath(d+'/A'),$.NSURL.fileURLWithPath(d+'/B'),$(),0,null,e);
t('replace a folder',r&&get(d+'/A/2')=='2'&&!fm.fileExistsAtPath(d+'/B'),r+' '+ls(d)+' '+(e.isNil()?'':e.localizedDescription.js));
var u=fm.URLForDirectoryInDomainAppropriateForURLCreateError(99,1,$.NSURL.fileURLWithPath(d+'/a.txt'),true,null); t('replacement folder',!u.isNil(),'nil');
out.join('\n')
