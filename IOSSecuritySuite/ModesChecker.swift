//
//  ModesChecker.swift
//  IOSSecuritySuite
//
//  Created by Wojciech Reguła on 28/03/2024.
//  Copyright © 2024 wregula. All rights reserved.
//

import Foundation

internal class ModesChecker {
  
  static func amIInLockdownMode() -> Bool {
    return UserDefaults.standard.bool(forKey: "LDMGlobalEnabled")
  }
  
  // Developer Mode exists since iOS 16. AMFI exposes its state through a read-only sysctl.
  static func amIInDeveloperMode() -> Bool {
    var value: Int32 = 0
    var size = MemoryLayout<Int32>.size
    
    guard sysctlbyname("security.mac.amfi.developer_mode_status", &value, &size, nil, 0) == 0 else {
      return false
    }
    
    return value == 1
  }
  
}
