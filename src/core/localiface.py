'''
localiface.py

Local storage interface for the IOP WOPI server.
Note that this interface is meant for development purposes only,
and it is supported on Linux and WSL for Windows, not
on native Windows nor on native MacOS systems as they lack
support for extended attributes.

Main author: Giuseppe.LoPresti@cern.ch, CERN/IT-ST
'''

import time
import os
import fcntl
import warnings
from stat import S_ISDIR
import core.commoniface as common
import core.wopimetrics as wmetrics

# module-wide state
config = None
log = None
homepath = None


class Flock:
    '''A simple class to lock/unlock when entering/leaving a runtime context
    credits: https://github.com/misli/python-flock/blob/master/flock.py
    Could be used as a PoC for the production storage interfaces'''

    def __init__(self, fd, blocking=False):
        '''Instance init'''
        self.fd = fd
        self.op = fcntl.LOCK_EX
        if not blocking:
            self.op |= fcntl.LOCK_NB

    def __enter__(self):
        '''Called on `with`'''
        fcntl.flock(self.fd, self.op)
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback):
        '''Called when exiting a `with` runtime context'''
        fcntl.flock(self.fd, fcntl.LOCK_UN)


def _getfilepath(filepath):
    '''map the given filepath into the target fs by prepending the homepath (see storagehomepath in wopiserver.conf)'''
    return os.path.normpath(homepath + os.sep + filepath)


def init(inconfig, inlog):
    '''Init module-level variables'''
    global config               # pylint: disable=global-statement
    global log                  # pylint: disable=global-statement
    global homepath             # pylint: disable=global-statement
    common.config = config = inconfig
    log = inlog
    homepath = config.get('local', 'storagehomepath')
    try:
        # validate the given storagehomepath folder
        mode = os.stat(homepath).st_mode
        if not S_ISDIR(mode):
            raise IOError('Not a directory')
    except IOError as e:
        raise IOError(f'Could not stat storagehomepath folder {homepath}: {e}') from e
    # all right but inform the user
    log.warning('msg="Use this local storage interface for test/development purposes only, not for production"')


def healthcheck():
    '''Probes the storage and returns a status message. For local storage, we just stat the root'''
    try:
        stat(None, '/', None)
        return 'Warning'   # to please CodeQL but never reached
    except IOError as e:
        if str(e) == 'Is a directory':
            # that's expected, yet we return warning as this is a test/dev storage interface
            log.debug('msg="Executed health check against storage root"')
            return 'Warning'
        # any other error is a failure
        log.error('msg="Health check failed against storage root" error="%s"' % e)
        return str(e)


def getuseridfromcreds(_token, _wopiuser):
    '''Maps a Reva token and wopiuser to the credentials to be used to access the storage.
    For the localfs case, this is trivially hardcoded'''
    return '0:0', 'root!0:0'


def stat(_endpoint, filepath, _userid):
    '''Stat a file and returns (size, mtime) as well as other extended info.
    This method assumes that the given userid has access.'''
    try:
        tstart = time.time()
        statInfo = os.stat(_getfilepath(filepath))
        tend = time.time()
        wmetrics.observestorage('stat', tend - tstart)
        log.info('msg="Invoked stat" inode="%d" filepath="%s" elapsedTimems="%.1f"' %
                 (statInfo.st_ino, _getfilepath(filepath), (tend - tstart) * 1000))
        if S_ISDIR(statInfo.st_mode):
            raise IOError('Is a directory')
        try:
            xattrs = {
                k.strip('user.'): _decode_xattr(os.getxattr(_getfilepath(filepath), k))
                for k in os.listxattr(_getfilepath(filepath))
            }
        except OSError as e:
            log.info('msg="Failed to invoke listxattr/getxattr" inode="%d" filepath="%s" exception="%s"' %
                     statInfo.st_ino, _getfilepath(filepath), e)
            xattrs = {}
        return {
            'inode': common.encodeinode('local', str(statInfo.st_ino)),
            'filepath': filepath,
            'ownerid': str(statInfo.st_uid) + ':' + str(statInfo.st_gid),
            'size': statInfo.st_size,
            'mtime': statInfo.st_mtime,
            'etag': str(statInfo.st_mtime),
            'xattrs': xattrs,
        }
    except (FileNotFoundError, PermissionError) as e:
        raise IOError(e) from e


def statx(endpoint, filepath, userid):
    '''Get extended stat info (inode, filepath, ownerid, size, mtime). Equivalent to stat in the case of local storage'''
    return stat(endpoint, filepath, userid)


def _validatelock(filepath, currlock, lockmd, op, log):
    '''Common logic for validating locks: duplicates some logic
    natively implemented by EOS and Reva on the other storage interfaces'''
    appname = value = None
    if lockmd:
        appname, value = lockmd
    try:
        if not currlock or currlock['expiration']['seconds'] < time.time():
            if op == 'writefile':
                # overwriting a file with a missing or expired lock is ok
                return
            else:
                # other operations require a valid pre-existing lock
                raise IOError(common.EXCL_ERROR)
        if appname and currlock['app_name'] != appname:
            raise IOError(common.EXCL_ERROR + f", file is locked by {currlock['app_name']}")
        if value != currlock['lock_id']:
            raise IOError(common.EXCL_ERROR)
    except IOError as e:
        log.warning('msg="Failed to %s" filepath="%s" appname="%s" lockid="%s" currlock="%s" reason="%s"' %
                    (op, filepath, appname, value, currlock, e))
        raise


def setxattr(endpoint, filepath, userid, key, value, lockmd):
    '''Set the extended attribute <key> to <value> on behalf of the given userid'''
    try:
        os.setxattr(_getfilepath(filepath), 'user.' + key, str(value).encode())
    except OSError as e:
        log.error(f'msg="Failed to setxattr" filepath="{filepath}" key="{key}" exception="{e}"')
        raise IOError(e) from e


def _getxattr(filepath, key):
    '''Internal only: get the extended attribute <key>, do not raise exceptions'''
    try:
        return os.getxattr(_getfilepath(filepath), 'user.' + key).decode('UTF-8')
    except OSError as e:
        log.warning(f'msg="Failed to getxattr or missing key" filepath="{filepath}" key="{key}" exception="{e}"')
        return None


def rmxattr(endpoint, filepath, userid, key, lockmd):
    '''Remove the extended attribute <key> on behalf of the given userid'''
    try:
        os.removexattr(_getfilepath(filepath), 'user.' + key)
    except OSError as e:
        log.error(f'msg="Failed to rmxattr" filepath="{filepath}" key="{key}" exception="{e}"')
        raise IOError(e) from e


def setlock(endpoint, filepath, userid, appname, value):
    '''Set the lock as an xattr on behalf of the given userid'''
    log.debug(f'msg="Invoked setlock" filepath="{filepath}" value="{value}"')
    with open(_getfilepath(filepath)) as fd:
        fl = Flock(fd)    # ensures atomicity of the following operations
        try:
            with fl:
                if not getlock(endpoint, filepath, userid):
                    log.debug(f'msg="setlock: invoking setxattr" filepath="{filepath}" value="{value}"')
                    setxattr(endpoint, filepath, '0:0', common.LOCKKEY, common.genrevalock(appname, value), None)
                else:
                    raise IOError(common.EXCL_ERROR)
        except BlockingIOError as e:
            log.error(f'msg="File already flocked" filepath="{filepath}" exception="{e}"')
            raise IOError(common.EXCL_ERROR) from e


def getlock(endpoint, filepath, _userid):
    '''Get the lock metadata as an xattr on behalf of the given userid'''
    rawl = _getxattr(filepath, common.LOCKKEY)
    if rawl:
        lock = common.retrieverevalock(rawl)
        if lock['expiration']['seconds'] > time.time():
            log.debug(f'msg="Invoked getlock" filepath="{filepath}"')
            return lock
        # otherwise, the lock had expired: drop it and return None
        log.debug(f'msg="getlock: removed stale lock" filepath="{filepath}"')
        rmxattr(endpoint, filepath, '0:0', common.LOCKKEY, None)
    return None


def refreshlock(endpoint, filepath, userid, appname, value, oldvalue=None):
    '''Refresh the lock value as an xattr on behalf of the given userid'''
    currlock = getlock(endpoint, filepath, userid)
    if not oldvalue and currlock:
        # this is a pure refresh operation
        oldvalue = currlock['lock_id']
    _validatelock(filepath, currlock, (appname, oldvalue), 'refreshlock', log)
    # this is non-atomic, but if we get here the lock was already held
    log.debug(f'msg="Invoked refreshlock" filepath="{filepath}" value="{value}"')
    setxattr(endpoint, filepath, '0:0', common.LOCKKEY, common.genrevalock(appname, value), None)


def unlock(endpoint, filepath, userid, appname, value):
    '''Remove the lock as an xattr on behalf of the given userid'''
    _validatelock(filepath, getlock(endpoint, filepath, userid), (appname, value), 'unlock', log)
    log.debug(f'msg="Invoked unlock" filepath="{filepath}" value="{value}"')
    rmxattr(endpoint, filepath, '0:0', common.LOCKKEY, None)


def readfile(_endpoint, filepath, _userid, _lockid):
    '''Read a file as root (the userid parameter is ignored). Note that the function is a generator, managed by the app server.'''
    log.debug(f'msg="Invoking readFile" filepath="{filepath}"')
    try:
        tstart = time.time()
        chunksize = config.getint('io', 'chunksize')
        with open(_getfilepath(filepath), mode='rb', buffering=chunksize) as f:
            tend = time.time()
            wmetrics.observestorage('read', tend - tstart)
            log.info(f'msg="File open for read" filepath="{filepath}" elapsedTimems="{(tend - tstart) * 1000:.1f}"')
            # the actual read is buffered and managed by the app server
            for chunk in iter(lambda: f.read(chunksize), b''):
                yield chunk
    except FileNotFoundError as fnfe:
        # log this case as info to keep the logs cleaner
        log.info(f'msg="File not found on read" filepath="{filepath}"')
        raise IOError('No such file or directory') from fnfe
    except OSError as e:
        log.error(f'msg="Error opening the file for read" filepath="{filepath}" error="{e}"')
        raise IOError(e) from e


def writefile(endpoint, filepath, userid, content, size, lockmd, islock=False, noversion=False):
    '''Write a file on behalf of the given userid. The entire content is written and any
    pre-existing content is deleted.  With islock=True, the file is opened with O_CREAT|O_EXCL.
    The noversion argument is ignored for local storage.'''
    stream = True
    if size == -1:
        if isinstance(content, str):
            content = bytes(content, 'UTF-8')
        size = len(content)
        stream = False
    if lockmd:
        _validatelock(filepath, getlock(endpoint, filepath, userid), lockmd, 'writefile', log)
    elif getlock(endpoint, filepath, userid):
        raise IOError(common.EXCL_ERROR)
    log.debug('msg="Invoking writeFile" filepath="%s" size="%d"' % (filepath, size))
    tstart = time.time()
    written = 0
    if islock:
        warnings.simplefilter("ignore", ResourceWarning)
        try:
            # apparently there's no way to pass O_CREAT without O_TRUNC to the python/C f.open()!
            # cf. https://stackoverflow.com/questions/38530910/python-open-flags-for-open-or-create
            # so we resort to the os-level open(), with some caveats
            fd = os.open(_getfilepath(filepath), os.O_CREAT | os.O_EXCL)
            f = os.fdopen(fd, mode='wb')
            tend = time.time()
            written = f.write(content)        # os.write(fd, ...) raises EBADF?
            os.close(fd)     # f.close() raises EBADF! while this works
            # as f goes out of scope here, we'd get a false ResourceWarning, which is ignored by the above filter
        except FileExistsError as e:
            log.info(f'msg="File exists on write but islock flag requested" filepath="{filepath}"')
            raise IOError(common.EXCL_ERROR) from e
        except OSError as e:
            log.warning(f'msg="Error writing file in O_EXCL mode" filepath="{filepath}" error="{e}"')
            raise IOError(e) from e
    else:
        try:
            with open(_getfilepath(filepath), mode='wb') as f:
                tend = time.time()
                if stream:
                    chunksize = config.getint('io', 'chunksize')
                    o = 0
                    while True:
                        chunk = content.read(chunksize)
                        if len(chunk) == 0:
                            break
                        f.seek(o)
                        written += f.write(chunk)
                        o += len(chunk)
                else:
                    written = f.write(content)
        except OSError as e:
            log.error(f'msg="Error writing file" filepath="{filepath}" error="{e}"')
            raise IOError(e) from e
    if written != size:
        raise IOError('Written %d bytes but content is %d bytes' % (written, size))
    wmetrics.observestorage('write', tend - tstart)
    log.info('msg="File written successfully" filepath="%s" elapsedTimems="%.1f" islock="%s"' %
             (filepath, (tend - tstart) * 1000, islock))


def renamefile(endpoint, origfilepath, newfilepath, userid, lockmd):
    '''Rename a file from origfilepath to newfilepath on behalf of the given userid.'''
    currlock = getlock(endpoint, origfilepath, userid)
    if currlock:
        # enforce lock only if previously set
        _validatelock(origfilepath, currlock, lockmd, 'renamefile', log)
    try:
        os.rename(_getfilepath(origfilepath), _getfilepath(newfilepath))
    except OSError as e:
        raise IOError(e) from e


def removefile(_endpoint, filepath, _userid, force=False):
    '''Remove a file on behalf of the given userid.
       The force argument is irrelevant and ignored for local storage.'''
    try:
        os.remove(_getfilepath(filepath))
    except OSError as e:
        raise IOError(e) from e
        
def _decode_xattr(value: bytes):
    """UTF-8-Text as str, else RAW-Bytes."""
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value
