//
//  CodeSigningInfo.swift
//  Ice
//

import Foundation
import Security

/// Information about the current process's code signature.
enum CodeSigningInfo {
    /// A Boolean value that indicates whether the process was signed by an Apple developer team.
    static let hasTeamIdentifier: Bool = {
        var dynamicCode: SecCode?
        guard
            SecCodeCopySelf([], &dynamicCode) == errSecSuccess,
            let dynamicCode
        else {
            return false
        }

        var staticCode: SecStaticCode?
        guard
            SecCodeCopyStaticCode(dynamicCode, [], &staticCode) == errSecSuccess,
            let staticCode
        else {
            return false
        }

        var rawSigningInfo: CFDictionary?
        guard
            SecCodeCopySigningInformation(
                staticCode,
                SecCSFlags(rawValue: kSecCSSigningInformation),
                &rawSigningInfo
            ) == errSecSuccess,
            let signingInfo = rawSigningInfo as? [CFString: Any],
            let teamIdentifier = signingInfo[kSecCodeInfoTeamIdentifier] as? String
        else {
            return false
        }

        return !teamIdentifier.isEmpty
    }()
}
