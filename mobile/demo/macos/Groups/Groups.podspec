Pod::Spec.new do |s|
  s.name                = 'Groups'
  s.version             = '0.0.1'
  s.summary             = 'warren private groups (mobile/groups), built by tool/bind.sh'
  s.homepage            = 'https://github.com/getlantern/warren'
  s.license             = { :type => 'GPL' }
  s.author              = 'Lantern'
  s.source              = { :path => '.' }
  s.platform            = :osx, '10.15'
  s.vendored_frameworks = 'Groups.xcframework'
  s.libraries           = 'resolv'
end
