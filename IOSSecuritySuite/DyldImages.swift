//
//  DyldImages.swift
//  IOSSecuritySuite
//
//  Copyright © 2026 wregula. All rights reserved.
//

import Foundation
import MachO

/// Reads the list of loaded images straight from dyld's `dyld_all_image_infos` structure
/// (obtained via `task_info(TASK_DYLD_INFO)`) instead of the `_dyld_*` API functions.
///
/// Jailbreak-hiding tweaks commonly hook `_dyld_image_count` / `_dyld_get_image_name` /
/// `_dyld_get_image_header` to hide injected libraries. The `dyld_all_image_infos` table is the
/// one dyld maintains for debuggers, so reading it directly is not affected by those hooks.
internal enum DyldImages {
  struct Image {
    let header: UnsafePointer<mach_header>
    let path: String
  }

  /// Pointer to this process' `dyld_all_image_infos`, or nil if `task_info` failed.
  static func allImageInfos() -> UnsafePointer<dyld_all_image_infos>? {
    var info = task_dyld_info_data_t()
    var count = mach_msg_type_number_t(
      MemoryLayout<task_dyld_info_data_t>.size / MemoryLayout<natural_t>.size
    )

    let kr = withUnsafeMutablePointer(to: &info) {
      $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(TASK_DYLD_INFO), $0, &count)
      }
    }

    guard kr == KERN_SUCCESS else {
      return nil
    }

    return UnsafePointer<dyld_all_image_infos>(bitPattern: UInt(info.all_image_info_addr))
  }

  /// Images read directly from `dyld_all_image_infos.infoArray`.
  /// Returns nil when the table is unavailable (e.g. dyld is updating it at this very moment).
  static func directImages() -> [Image]? {
    guard let infos = allImageInfos() else {
      return nil
    }

    // dyld sets infoArray to NULL while it modifies the table, so take one snapshot.
    let count = Int(infos.pointee.infoArrayCount)
    guard let array = infos.pointee.infoArray, count > 0 else {
      return nil
    }

    var images: [Image] = []
    images.reserveCapacity(count)

    for index in 0..<count {
      let entry = array[index]
      guard let header = entry.imageLoadAddress else { continue }
      let path = entry.imageFilePath.map { String(cString: $0) } ?? ""
      images.append(Image(header: header, path: path))
    }

    return images
  }

  /// Images reported by the public (hookable) `_dyld_*` API.
  static func apiImages() -> [Image] {
    var images: [Image] = []
    let count = _dyld_image_count()

    for index in 0..<count {
      guard let header = _dyld_get_image_header(index) else { continue }
      let path = _dyld_get_image_name(index).map { String(cString: $0) } ?? ""
      images.append(Image(header: header, path: path))
    }

    return images
  }

  /// Paths of all loaded images: the direct table merged with the API list,
  /// so a library hidden from either source is still visible.
  static func loadedImagePaths() -> [String] {
    var seen = Set<String>()
    var paths: [String] = []

    for image in (directImages() ?? []) + apiImages() where !image.path.isEmpty {
      if seen.insert(image.path).inserted {
        paths.append(image.path)
      }
    }

    return paths
  }

  /// Images present in dyld's own table but missing from the `_dyld_*` API results.
  /// A non-empty result means the dyld API is being filtered (hooked).
  /// Images are compared by load address, which is stable regardless of how paths are spelled.
  static func imagesHiddenFromAPI() -> [Image] {
    guard let before = directImages() else {
      return []
    }

    let apiHeaders = Set(apiImages().map { UInt(bitPattern: $0.header) })

    // Re-read the table and only report images present in both snapshots,
    // so an image unloaded (dlclose) between the two reads is not a false positive.
    guard let after = directImages() else {
      return []
    }
    let stillLoaded = Set(after.map { UInt(bitPattern: $0.header) })

    return before.filter {
      let address = UInt(bitPattern: $0.header)
      return stillLoaded.contains(address) && !apiHeaders.contains(address)
    }
  }

  /// Mach header of the main executable (`MH_EXECUTE`), found via the direct table
  /// with a fallback to `_dyld_get_image_header(0)`.
  static func mainExecutableHeader() -> UnsafePointer<mach_header>? {
    if let image = directImages()?.first(where: { $0.header.pointee.filetype == UInt32(MH_EXECUTE) }) {
      return image.header
    }

    return _dyld_get_image_header(0)
  }
}
