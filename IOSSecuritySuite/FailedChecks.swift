//
//  FailedChecks.swift
//  IOSSecuritySuite
//
//  Created by im on 06/02/23.
//  Copyright © 2023 wregula. All rights reserved.
//

import Foundation

/// Tuple with check (``FailedCheck``) and failMessage (String)
public typealias FailedCheckType = (check: FailedCheck, failMessage: String)

/// A list of possible checks made by this library
public enum FailedCheck: CaseIterable {
  case urlSchemes
  case existenceOfSuspiciousFiles
  case suspiciousFilesCanBeOpened
  case restrictedDirectoriesWriteable
  case fork
  case symbolicLinks
  case dyld
  case openedPorts
  case pSelectFlag
  case suspiciousObjCClasses
  /// Data left behind by jailbreak apps (preferences, caches, snapshots), also after the jailbreak was removed
  case jailbreakAppsArtifacts
  /// Non-standard mounts: fakelib mounted over /usr/lib or unexpected bindfs mounts
  case suspiciousMounts
  /// Images present in dyld's own image table are hidden from the `_dyld_*` API (API is hooked)
  case dyldImageListTampered
  /// Mach services registered by jailbreak daemons (substrated, jailbreakd) are reachable
  case jailbreakMachServices
}
