export function Profile({ profile }) {
  return <div dangerouslySetInnerHTML={{ __html: profile.bio }} />;
}
