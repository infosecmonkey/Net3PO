//! Permissions calculator: Unix modes (octal, `ls -l` and chmod clauses),
//! umask, POSIX ACLs from `getfacl`, and Windows `icacls` output explained.

pub mod acl;
pub mod commands;
pub mod icacls;
pub mod mode;
