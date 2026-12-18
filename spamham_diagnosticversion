#!/usr/bin/env bash

# DIAGNOSTIC VERSION OF spamham (found here: /etc/cron.daily/spamham)
#
# Replace contents of /etc/cron.daily/spamham with this script to enable
# diagnostic logging and safe exit if correct permissions etc. are not
# found. Server admin is sent email log each time diagnostic version runs.

# Author: Zhang Huangbin <zhb@iredmail.org>
# Purpose: Copy spam/ham to another directory and call sa-learn to learn.

# Paths to find program.
export PATH="/bin:/usr/bin:/usr/local/bin:$PATH"

export OWNER="mail"
export GROUP="mail"

# The SPAMD daemon user.
export SPAMD_USER='debian-spamd'

# A temporary lock file. should be removed after successfully examed messages.
export LOCK_FILE='/tmp/scan_reported_mails.lock'

# Logging to syslog with 'logger' command.
export LOG='logger -p local5.info -t scan_reported_mails'

# 'sa-learn' command, with optional arguments.
export SA_LEARN="sa-learn --no-sync"

# Spool directory.
# Must be owned by mail:mail.
export SPOOL_DIR='/var/mail/imapsieve_copy'

# Directories which store spam and ham emails.
# These 2 should be created while setup Dovecot antispam plugin.
export SPOOL_SPAM_DIR="${SPOOL_DIR}/spam"
export SPOOL_HAM_DIR="${SPOOL_DIR}/ham"

# Directory used to store emails we're going to process.
# We will copy new spam/ham messages to these directories, scan them, then
# remove them.
export SPOOL_LEARN_SPAM_DIR="${SPOOL_DIR}/processing/spam"
export SPOOL_LEARN_HAM_DIR="${SPOOL_DIR}/processing/ham"

# Shared lock to prevent concurrent SpamAssassin Bayes operations.
exec 9>/run/lock/spamassassin-bayes.lock
flock -x 9

##########################################################################
# Diagnostic logging
##########################################################################

diag_time() {
  date '+%Y-%m-%d %H:%M:%S'
}

diag_file() {
    local f="$1"

    if [[ -e "$f" ]]; then
        stat -c '%n : %U:%G %a (%s bytes)' "$f"
    else
        echo "$f : MISSING"
    fi
}

diag_state() {

echo
echo "------------------------------------------------------------"
echo "$1"
echo "------------------------------------------------------------"

diag_file /var/lib/spamassassin/bayes_journal
diag_file /var/lib/spamassassin/bayes_seen
diag_file /var/lib/spamassassin/bayes_toks

echo
}

echo
echo "============================================================"
echo "Spam/Ham Learning Report"
echo "Started : $(diag_time)"
echo "Host    : $(hostname)"
echo "============================================================"
echo

if [[ -e /var/lib/spamassassin/bayes_journal ]]; then

    JOURNAL_OWNER=$(stat -c '%U' /var/lib/spamassassin/bayes_journal)
    JOURNAL_GROUP=$(stat -c '%G' /var/lib/spamassassin/bayes_journal)
    JOURNAL_MODE=$(stat -c '%a' /var/lib/spamassassin/bayes_journal)

    if [[ "$JOURNAL_OWNER" != "debian-spamd" ]] || \
       [[ "$JOURNAL_GROUP" != "debian-spamd" ]] || \
       [[ "$JOURNAL_MODE" != "660" ]]; then

        echo
        echo "**********************************************************************"
        echo "ERROR"
        echo
        echo "bayes_journal ownership or permissions are incorrect."
        echo
        echo "Expected:"
        echo "    Owner : debian-spamd"
        echo "    Group : debian-spamd"
        echo "    Mode  : 660"
        echo
        echo "Found:"
        stat /var/lib/spamassassin/bayes_journal
        echo
        echo "Spam/Ham learning has been ABORTED."
        echo "This is intentional so the problem can be investigated."
        echo "**********************************************************************"

        exit 1
    fi
fi

##########################################################################

if [ -e ${LOCK_FILE} ]; then
  find $(dirname ${LOCK_FILE}) -maxdepth 1 -ctime 1 "$(basename ${LOCK_FILE})" >/dev/null 2>&1
  if [ X"$?" == X'0' ]; then
    rm -f ${LOCK_FILE} >/dev/null 2>&1
  else
    ${LOG} "Lock file exists (${LOCK_FILE}), abort."
    echo "Lock file exists (${LOCK_FILE}), abort."
    diag_state "Abort due to lock file"
    exit
  fi
fi

for dir in "${SPOOL_DIR}" "${SPOOL_LEARN_SPAM_DIR}" "${SPOOL_LEARN_HAM_DIR}"; do
    mkdir -p "${dir}"
    chown "${OWNER}:${GROUP}" "${dir}"
    chmod 0775 "${dir}"
done

SPAM_COUNT=$(find "${SPOOL_SPAM_DIR}" -type f -name '*.eml' 2>/dev/null | wc -l)
HAM_COUNT=$(find "${SPOOL_HAM_DIR}" -type f -name '*.eml' 2>/dev/null | wc -l)

echo
echo "Spam messages waiting : ${SPAM_COUNT}"
echo "Ham messages waiting  : ${HAM_COUNT}"
echo

# If there're a lot files, direct 'mv' command may fail with error like
# 'argument list too long', so we need 'find' in this case.
[[ -d ${SPOOL_SPAM_DIR} ]] && find ${SPOOL_SPAM_DIR} -name '*.eml' -exec mv -t ${SPOOL_LEARN_SPAM_DIR}/ {} +
[[ -d ${SPOOL_HAM_DIR} ]] && find ${SPOOL_HAM_DIR} -name '*.eml' -exec mv -t ${SPOOL_LEARN_HAM_DIR}/ {} +

# During setup, we added the SpamAssassin user debian-spamd to the mail group,
# so now we just need to allow this group to read the files we've moved
find ${SPOOL_LEARN_SPAM_DIR} -type f -name '*.eml' -exec chmod 640 {} \;
find ${SPOOL_LEARN_HAM_DIR} -type f -name '*.eml' -exec chmod 640 {} \;

# Try to delete empty directory, if failed, that means we have some messages to
# scan.
rmdir ${SPOOL_LEARN_SPAM_DIR} &>/dev/null
if [[ X"$?" != X'0' ]]; then

  echo "Running as ${SPAMD_USER}: ${SA_LEARN} --spam ${SPOOL_LEARN_SPAM_DIR}"

  output="$(sudo -u ${SPAMD_USER} ${SA_LEARN} --spam ${SPOOL_LEARN_SPAM_DIR} 2>&1)"
  rc=$?

  echo "Exit code: ${rc}"
  echo "${output}"

  rm -rf ${SPOOL_LEARN_SPAM_DIR} &>/dev/null
  ${LOG} '[SPAM]' "${output}"
fi

rmdir ${SPOOL_LEARN_HAM_DIR} &>/dev/null
if [[ X"$?" != X'0' ]]; then

  echo "Running as ${SPAMD_USER}: ${SA_LEARN} --ham ${SPOOL_LEARN_HAM_DIR}"

  output="$(sudo -u ${SPAMD_USER} ${SA_LEARN} --ham ${SPOOL_LEARN_HAM_DIR} 2>&1)"
  rc=$?

  echo "Exit code: ${rc}"
  echo "${output}"

  rm -rf ${SPOOL_LEARN_HAM_DIR} &>/dev/null
  ${LOG} '[CLEAN]' "${output}"
fi

diag_state "Before sa-learn --sync"

echo
echo "Running sa-learn --sync..."

SYNC_OUTPUT=$(sudo -u ${SPAMD_USER} sa-learn --sync 2>&1)
SYNC_RC=$?

echo "${SYNC_OUTPUT}"

if [[ ${SYNC_RC} -eq 0 ]]; then
    echo
    echo "Sync status : OK"
else
    echo
    echo "Sync status : FAILED"
fi

diag_state "After sa-learn --sync"

rm -f ${LOCK_FILE} &>/dev/null

echo
echo "========================================================================="

if [[ ${SYNC_RC} -eq 0 && ! -e /var/lib/spamassassin/bayes_journal ]]; then
    echo "Overall status : OK"
    echo "Journal check  : PASS"
    echo "Sync check     : PASS"
else
    echo "Overall status : WARNING"

    if [[ ${SYNC_RC} -ne 0 ]]; then
        echo "Sync check     : FAILED"
    fi

    if [[ -e /var/lib/spamassassin/bayes_journal ]]; then
        echo "Journal check  : FAILED (journal still exists)"
    fi
fi

echo
echo "========================================================================="
echo "Finished: $(diag_time)"
echo "========================================================================="
echo
echo "This is a temporary diagnostic version of /etc/cron.daily/spamham."
echo
echo "Once diagnostics are no longer needed, replace it with the version here:"
echo "https://github.com/fearworksmedia/v-hestiacp-sieve/blob/master/sieve/scan_reported_mails"
echo
echo "=========================================================================="

