#!/usr/bin/env python3
import argparse
import logging
import os
import shutil
import subprocess
import tempfile
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("-upx", action="store_true")
parser.add_argument("-i", type=int)
args = parser.parse_args()

PROJECT_NAME = 'mosdns'
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RELEASE_DIR = os.path.join(SCRIPT_DIR, 'release')

logger = logging.getLogger(__name__)

# more info: https://golang.org/doc/install/source
# [(env : value),(env : value)]
envs = [
    [['GOOS', 'darwin'], ['GOARCH', 'amd64']],
    [['GOOS', 'darwin'], ['GOARCH', 'arm64']],
    # [['GOOS', 'linux'], ['GOARCH', '386']],
    [['GOOS', 'linux'], ['GOARCH', 'amd64']],

    [['GOOS', 'linux'], ['GOARCH', 'arm'], ['GOARM', '5']],
    [['GOOS', 'linux'], ['GOARCH', 'arm'], ['GOARM', '6']],
    [['GOOS', 'linux'], ['GOARCH', 'arm'], ['GOARM', '7']],
    [['GOOS', 'linux'], ['GOARCH', 'arm64']],

    # [['GOOS', 'linux'], ['GOARCH', 'mips'], ['GOMIPS', 'hardfloat']],
    # [['GOOS', 'linux'], ['GOARCH', 'mips'], ['GOMIPS', 'softfloat']],
    # [['GOOS', 'linux'], ['GOARCH', 'mipsle'], ['GOMIPS', 'hardfloat']],
    [['GOOS', 'linux'], ['GOARCH', 'mipsle'], ['GOMIPS', 'softfloat']],

    # [['GOOS', 'linux'], ['GOARCH', 'mips64'], ['GOMIPS64', 'hardfloat']],
    # [['GOOS', 'linux'], ['GOARCH', 'mips64'], ['GOMIPS64', 'softfloat']],
    [['GOOS', 'linux'], ['GOARCH', 'mips64le'], ['GOMIPS64', 'hardfloat']],
    # [['GOOS', 'linux'], ['GOARCH', 'mips64le'], ['GOMIPS64', 'softfloat']],

    [['GOOS', 'linux'], ['GOARCH', 'ppc64le']],

    # [['GOOS', 'freebsd'], ['GOARCH', '386']],
    [['GOOS', 'freebsd'], ['GOARCH', 'amd64']],

    # [['GOOS', 'windows'], ['GOARCH', '386']],
    [['GOOS', 'windows'], ['GOARCH', 'amd64']],
]


def git(repo, *git_args, check=True):
    """Run git in repo and return its stripped stdout."""
    cmd = ['git', '-C', repo, *git_args]
    try:
        proc = subprocess.run(cmd, check=check, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f'{" ".join(cmd)} failed: {e.stderr.strip()}') from e
    return proc.stdout.strip()


def prepare_build_tree(src_repo, commit):
    """Clone src_repo and check out commit, returning (temp_dir, clone_dir).

    Release artifacts must be built from a clean tree: Go stamps the binary
    with vcs.modified=true (and a +dirty version) when the checkout has
    untracked or modified files, and a linked git worktree is not stamped at
    all. A throwaway clone has a normal .git directory, contains only
    committed files, and is clean by construction.
    """
    temp_dir = tempfile.mkdtemp(prefix=f'{PROJECT_NAME}-release-')
    clone = os.path.join(temp_dir, 'src')
    logger.info(f'cloning {src_repo} to {clone} for a clean build tree')
    try:
        subprocess.check_call(['git', 'clone', '--no-local', '--quiet', src_repo, clone])
        try:
            subprocess.check_call(['git', '-C', clone, 'checkout', '--quiet', '--detach', commit])
        except subprocess.CalledProcessError as e:
            raise RuntimeError(
                f'cannot check out {commit} in the clean clone; '
                f'check that the source is a full clone (not shallow) and contains the commit object') from e
        head = git(clone, 'rev-parse', 'HEAD')
        if head != commit:
            raise RuntimeError(f'cloned HEAD is {head}, want {commit}')
        status = git(clone, 'status', '--porcelain')
        if status:
            raise RuntimeError(f'cloned tree is not clean:\n{status}')
    except BaseException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    return temp_dir, clone


def build_info_field(binary, field):
    """Return one field of a Go binary's build info, or an empty string."""
    out = subprocess.check_output(['go', 'version', '-m', binary], text=True)
    for line in out.splitlines():
        parts = line.strip().split('\t')
        if not parts or parts[0] != 'build':
            continue
        for part in parts[1:]:
            name, sep, value = part.partition('=')
            if sep and name == field:
                return value
    return ''


def check_vcs_stamp(binary, commit):
    """Fail the release when the artifact cannot be attributed to commit."""
    revision = build_info_field(binary, 'vcs.revision')
    modified = build_info_field(binary, 'vcs.modified')
    if revision != commit or modified != 'false':
        raise RuntimeError(
            f'{binary}: vcs.revision={revision!r} vcs.modified={modified!r}, '
            f'want vcs.revision={commit!r} and vcs.modified=false')


def go_build():
    logger.info(f'building {PROJECT_NAME}')

    global envs
    if args.i is not None:
        if not 0 <= args.i < len(envs):
            raise SystemExit(f'-i must be in 0..{len(envs) - 1}')
        envs = [envs[args.i]]

    src_repo = git(SCRIPT_DIR, 'rev-parse', '--show-toplevel')
    commit = git(src_repo, 'rev-parse', 'HEAD')

    dirty = git(src_repo, 'status', '--porcelain', '--untracked-files=no')
    if dirty:
        logger.warning('tracked files have uncommitted changes; the release is built '
                       'from %s and does NOT include them:\n%s', commit[:12], dirty)

    os.makedirs(RELEASE_DIR, exist_ok=True)
    temp_dir, clone = prepare_build_tree(src_repo, commit)
    try:
        try:
            VERSION = git(clone, 'describe', '--tags', '--long', '--always')
        except RuntimeError as e:
            raise RuntimeError(f'cannot determine VERSION: {e}') from e

        config_path = os.path.join(temp_dir, 'config.yaml')
        logger.info(f'generating {config_path} from {commit[:12]}')
        config_env = os.environ.copy()
        config_env['CGO_ENABLED'] = '0'
        try:
            subprocess.check_call(['go', 'run', '.', 'config', 'gen', config_path],
                                  cwd=clone, env=config_env)
        except Exception:
            logger.exception('failed to generate config template')
            raise

        failed = []
        for env in envs:
            os_env = os.environ.copy()  # new env
            # Release binaries are static (the CI workflow sets this too).
            # Without it, cross-compiling with cgo enabled fails, and a host
            # build would produce a dynamically linked binary. Force it even
            # when the caller's shell exports CGO_ENABLED=1.
            os_env['CGO_ENABLED'] = '0'

            s = PROJECT_NAME
            for pairs in env:
                os_env[pairs[0]] = pairs[1]  # add env
                s = s + '-' + pairs[1]
            zip_filename = s + '.zip'

            suffix = '.exe' if os_env['GOOS'] == 'windows' else ''
            bin_filename = PROJECT_NAME + suffix
            bin_path = os.path.join(temp_dir, bin_filename)
            zip_path = os.path.join(RELEASE_DIR, zip_filename)

            logger.info(f'building {zip_filename}')
            try:
                subprocess.check_call([
                    'go', 'build',
                    '-buildvcs=true',
                    '-ldflags', f'-s -w -X main.version={VERSION}',
                    '-trimpath',
                    '-o', bin_path,
                    '.',
                ], cwd=clone, env=os_env)
            except subprocess.CalledProcessError as e:
                logger.error(f'build {zip_filename} failed: {e.args}')
                failed.append(zip_filename)
                continue
            except Exception:
                logger.exception('unknown err')
                failed.append(zip_filename)
                continue

            # Fatal on purpose: a release artifact with a dirty or different
            # revision must not be published.
            check_vcs_stamp(bin_path, commit)

            try:
                if args.upx:
                    try:
                        subprocess.check_call(['upx', '-9', '-q', bin_path],
                                              stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                    except FileNotFoundError:
                        logger.error('upx not found; install upx or omit -upx')
                    except subprocess.CalledProcessError as e:
                        logger.error(f'upx failed: {e.args}')

                with zipfile.ZipFile(zip_path, mode='w', compression=zipfile.ZIP_DEFLATED,
                                     compresslevel=5) as zf:
                    zf.write(bin_path, bin_filename)
                    zf.write(os.path.join(clone, 'README.md'), 'README.md')
                    zf.write(config_path, 'config.yaml')
                    zf.write(os.path.join(clone, 'LICENSE'), 'LICENSE')
            except Exception:
                logger.exception('unknown err')
                failed.append(zip_filename)

        if failed:
            raise SystemExit(f'release failed for targets: {", ".join(failed)}')
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    os.makedirs(RELEASE_DIR, exist_ok=True)
    go_build()
