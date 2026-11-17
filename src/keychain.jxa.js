// Run only through Session's private capture. macOS's security CLI takes secrets as
// arguments, so use the native API instead and pass the session key over stdin.
ObjC.import("Foundation")
ObjC.import("Security")

// oxlint-disable-next-line no-unused-vars -- osascript calls run() as the script entry point
function run(args) {
  var action = args[0]
  var service = args[1]
  var account = args[2]
  if (!service || !account || ["get", "set", "remove"].indexOf(action) === -1)
    throw new Error("Invalid Keychain operation")
  // Security constants are CFStringRefs; JXA needs their toll-free Objective-C
  // objects rather than the raw references when building an NSDictionary.
  var cf = ObjC.castRefToObject
  var query = $.NSMutableDictionary.alloc.init
  query.setObjectForKey(cf($.kSecClassGenericPassword), cf($.kSecClass))
  query.setObjectForKey($(service), cf($.kSecAttrService))
  query.setObjectForKey($(account), cf($.kSecAttrAccount))
  var missing = -25300
  var status
  if (action === "get") {
    query.setObjectForKey(cf($.kSecMatchLimitOne), cf($.kSecMatchLimit))
    query.setObjectForKey($.NSNumber.numberWithBool(true), cf($.kSecReturnData))
    var result = Ref()
    status = $.SecItemCopyMatching(query, result)
    // An empty result means nothing is saved; a stored session key is never empty.
    if (status === missing) return ""
    if (status === 0) return ObjC.unwrap($.NSString.alloc.initWithDataEncoding(cf(result[0]), $.NSUTF8StringEncoding))
    throw new Error("Keychain operation failed (" + status + ")")
  }
  // Both writes start by clearing the single saved session, so `set` replaces it.
  status = $.SecItemDelete(query)
  if (status !== 0 && status !== missing) throw new Error("Keychain operation failed (" + status + ")")
  if (action === "remove") return "removed"
  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
  if (data.length === 0) throw new Error("Empty Keychain input")
  query.setObjectForKey(data, cf($.kSecValueData))
  status = $.SecItemAdd(query, null)
  if (status !== 0) throw new Error("Keychain operation failed (" + status + ")")
  return "saved"
}
